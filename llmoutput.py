#!/usr/bin/env python3
"""
llmoutput - LLM Output Sanitization Checker for Python

Static analyzer that detects when LLM output is used in dangerous operations
without proper validation or sanitization.

Tracks LLM API calls and traces response variables to flag:
- eval/exec of LLM output
- SQL queries with LLM content
- Shell commands with LLM content  
- HTML rendering without escaping
- File operations with LLM-controlled paths
- Unsafe JSON/YAML parsing

Zero dependencies - uses only Python stdlib.
"""

import argparse
import ast
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Set

__version__ = "0.1.0"

# Severity levels
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"
INFO = "INFO"

# LLM client call patterns that return potentially untrusted output
LLM_CALL_PATTERNS = {
    # OpenAI
    "openai.ChatCompletion.create",
    "openai.chat.completions.create",
    "openai.Completion.create",
    "openai.completions.create",
    "client.chat.completions.create",
    "client.completions.create",
    "AsyncOpenAI.chat.completions.create",
    # Anthropic
    "anthropic.messages.create",
    "anthropic.completions.create",
    "client.messages.create",
    "Anthropic.messages.create",
    "AsyncAnthropic.messages.create",
    # LangChain
    "llm.invoke",
    "llm.predict",
    "llm.generate",
    "chain.invoke",
    "chain.run",
    "ChatOpenAI.invoke",
    "ChatAnthropic.invoke",
    # LlamaIndex
    "query_engine.query",
    "index.as_query_engine",
    # Generic patterns
    "generate_response",
    "get_completion",
    "ask_llm",
    "chat_completion",
}

# Dangerous operations that should not use unsanitized LLM output
DANGEROUS_SINKS = {
    # Code execution
    "eval": ("LO01", CRITICAL, "LLM output used in eval() - arbitrary code execution"),
    "exec": ("LO01", CRITICAL, "LLM output used in exec() - arbitrary code execution"),
    "compile": ("LO01", CRITICAL, "LLM output used in compile() - code compilation"),
    # SQL injection
    "execute": ("LO02", CRITICAL, "LLM output in SQL execute() - SQL injection risk"),
    "executemany": ("LO02", CRITICAL, "LLM output in SQL executemany() - SQL injection risk"),
    "cursor.execute": ("LO02", CRITICAL, "LLM output in cursor.execute() - SQL injection risk"),
    # Command injection
    "os.system": ("LO03", CRITICAL, "LLM output in os.system() - command injection"),
    "os.popen": ("LO03", CRITICAL, "LLM output in os.popen() - command injection"),
    "subprocess.run": ("LO03", HIGH, "LLM output in subprocess.run() - command injection risk"),
    "subprocess.call": ("LO03", HIGH, "LLM output in subprocess.call() - command injection risk"),
    "subprocess.Popen": ("LO03", HIGH, "LLM output in subprocess.Popen() - command injection risk"),
    # Deserialization
    "pickle.loads": ("LO04", CRITICAL, "LLM output in pickle.loads() - arbitrary code execution"),
    "yaml.load": ("LO04", CRITICAL, "LLM output in yaml.load() - arbitrary code execution"),
    "yaml.unsafe_load": ("LO04", CRITICAL, "LLM output in yaml.unsafe_load() - arbitrary code execution"),
    "marshal.loads": ("LO04", CRITICAL, "LLM output in marshal.loads() - arbitrary code execution"),
    # File operations with LLM-controlled paths
    "open": ("LO05", HIGH, "LLM output used in file path - path traversal risk"),
    "pathlib.Path": ("LO05", HIGH, "LLM output used in file path - path traversal risk"),
    "os.path.join": ("LO05", MEDIUM, "LLM output in path construction - validate path"),
    # HTML/Template injection
    "render_template_string": ("LO06", HIGH, "LLM output in template string - XSS/SSTI risk"),
    "Markup": ("LO06", MEDIUM, "LLM output marked safe without escaping - XSS risk"),
    "format_html": ("LO06", MEDIUM, "LLM output in HTML formatting - validate first"),
    # JSON parsing (less dangerous but worth noting)
    "json.loads": ("LO07", LOW, "LLM output parsed as JSON - ensure valid JSON expected"),
}

# Sanitization/validation functions that make LLM output safer
SANITIZERS = {
    # String sanitization
    "escape", "html.escape", "markupsafe.escape", "bleach.clean",
    "sanitize", "validate", "clean", "strip_tags",
    # JSON validation
    "json.loads",  # When followed by schema validation
    "pydantic.parse_obj", "pydantic.model_validate",
    # Path validation
    "os.path.basename", "os.path.normpath", "pathlib.Path.resolve",
    # SQL parameterization (not direct sanitizers but safe patterns)
    "parameterize", "quote",
    # Type checking
    "isinstance", "type",
    # Custom validation patterns
    "validate_output", "check_output", "verify_response",
}


@dataclass
class Finding:
    """A security finding."""
    file: str
    line: int
    col: int
    rule: str
    severity: str
    message: str
    llm_source: str = ""
    sink: str = ""
    suggestion: str = ""


@dataclass
class ScanResult:
    """Results from scanning a file."""
    file: str
    findings: list[Finding] = field(default_factory=list)
    llm_calls_found: int = 0
    error: Optional[str] = None


class TaintTracker(ast.NodeVisitor):
    """
    Tracks LLM output through the AST and flags dangerous uses.
    
    This is a simplified taint analysis - it tracks variable assignments
    and flags when tainted variables flow to dangerous sinks.
    """
    
    def __init__(self, source_lines: list[str], filename: str):
        self.source_lines = source_lines
        self.filename = filename
        self.findings: list[Finding] = []
        self.llm_calls_found = 0
        
        # Tainted variables (names that hold LLM output)
        self.tainted: Set[str] = set()
        # Track where taint came from for better messages
        self.taint_sources: dict[str, tuple[int, str]] = {}  # var -> (line, call)
        
        # Import tracking
        self.imports: dict[str, str] = {}
        self.from_imports: dict[str, tuple[str, str]] = {}
        
    def get_code_snippet(self, node: ast.AST) -> str:
        """Get source code for a node."""
        if hasattr(node, 'lineno') and node.lineno <= len(self.source_lines):
            return self.source_lines[node.lineno - 1].strip()
        return ""
    
    def add_finding(self, node: ast.AST, rule: str, severity: str, message: str,
                   llm_source: str = "", sink: str = "", suggestion: str = ""):
        """Add a finding."""
        self.findings.append(Finding(
            file=self.filename,
            line=getattr(node, 'lineno', 0),
            col=getattr(node, 'col_offset', 0),
            rule=rule,
            severity=severity,
            message=message,
            llm_source=llm_source,
            sink=sink,
            suggestion=suggestion,
        ))
    
    def visit_Import(self, node: ast.Import):
        """Track imports."""
        for alias in node.names:
            name = alias.asname or alias.name
            self.imports[name] = alias.name
        self.generic_visit(node)
    
    def visit_ImportFrom(self, node: ast.ImportFrom):
        """Track from imports."""
        module = node.module or ""
        for alias in node.names:
            name = alias.asname or alias.name
            self.from_imports[name] = (module, alias.name)
        self.generic_visit(node)
    
    def visit_Assign(self, node: ast.Assign):
        """Track assignments to detect tainted variables."""
        # Check if RHS is an LLM call
        if isinstance(node.value, ast.Call):
            call_name = self._get_call_name(node.value)
            if self._is_llm_call(call_name):
                self.llm_calls_found += 1
                # Mark all targets as tainted
                for target in node.targets:
                    var_name = self._get_var_name(target)
                    if var_name:
                        self.tainted.add(var_name)
                        self.taint_sources[var_name] = (node.lineno, call_name)
        
        # Check if RHS references a tainted variable
        elif self._is_tainted_expr(node.value):
            for target in node.targets:
                var_name = self._get_var_name(target)
                if var_name:
                    self.tainted.add(var_name)
                    # Propagate source info
                    source_var = self._get_tainted_var(node.value)
                    if source_var and source_var in self.taint_sources:
                        self.taint_sources[var_name] = self.taint_sources[source_var]
        
        # Check if RHS is an attribute access on tainted (e.g., response.content)
        elif isinstance(node.value, ast.Attribute):
            base_name = self._get_var_name(node.value.value)
            if base_name and base_name in self.tainted:
                for target in node.targets:
                    var_name = self._get_var_name(target)
                    if var_name:
                        self.tainted.add(var_name)
                        if base_name in self.taint_sources:
                            self.taint_sources[var_name] = self.taint_sources[base_name]
        
        # Check if RHS is a subscript on tainted (e.g., response["content"])
        elif isinstance(node.value, ast.Subscript):
            base_name = self._get_var_name(node.value.value)
            if base_name and base_name in self.tainted:
                for target in node.targets:
                    var_name = self._get_var_name(target)
                    if var_name:
                        self.tainted.add(var_name)
                        if base_name in self.taint_sources:
                            self.taint_sources[var_name] = self.taint_sources[base_name]
        
        self.generic_visit(node)
    
    def visit_Call(self, node: ast.Call):
        """Check function calls for dangerous sinks using tainted data."""
        call_name = self._get_call_name(node)
        
        # Check if this is a dangerous sink
        sink_info = self._get_sink_info(call_name)
        if sink_info:
            rule, severity, message = sink_info
            
            # Check if any argument is tainted
            for arg in node.args:
                if self._is_tainted_expr(arg):
                    tainted_var = self._get_tainted_var(arg)
                    source_info = self.taint_sources.get(tainted_var, (0, "LLM call"))
                    
                    self.add_finding(
                        node, rule, severity, message,
                        llm_source=f"Line {source_info[0]}: {source_info[1]}",
                        sink=call_name,
                        suggestion=self._get_suggestion(rule)
                    )
                    break
            
            # Check keyword arguments
            for kw in node.keywords:
                if self._is_tainted_expr(kw.value):
                    tainted_var = self._get_tainted_var(kw.value)
                    source_info = self.taint_sources.get(tainted_var, (0, "LLM call"))
                    
                    self.add_finding(
                        node, rule, severity, message,
                        llm_source=f"Line {source_info[0]}: {source_info[1]}",
                        sink=call_name,
                        suggestion=self._get_suggestion(rule)
                    )
                    break
        
        # Check for f-string SQL with tainted data
        if call_name in ('execute', 'cursor.execute', 'executemany'):
            if node.args:
                arg = node.args[0]
                if isinstance(arg, ast.JoinedStr):
                    # Check if any part of f-string is tainted
                    for value in arg.values:
                        if isinstance(value, ast.FormattedValue):
                            if self._is_tainted_expr(value.value):
                                tainted_var = self._get_tainted_var(value.value)
                                source_info = self.taint_sources.get(tainted_var, (0, "LLM call"))
                                self.add_finding(
                                    node, "LO02", CRITICAL,
                                    "LLM output in SQL f-string - SQL injection vulnerability",
                                    llm_source=f"Line {source_info[0]}: {source_info[1]}",
                                    sink="SQL query",
                                    suggestion="Use parameterized queries with placeholders"
                                )
                                break
        
        self.generic_visit(node)
    
    def visit_JoinedStr(self, node: ast.JoinedStr):
        """Check f-strings for tainted data in dangerous contexts."""
        # This is handled in visit_Call for SQL, but could be expanded
        self.generic_visit(node)
    
    def _get_call_name(self, node: ast.Call) -> str:
        """Get the full name of a function call."""
        if isinstance(node.func, ast.Name):
            name = node.func.id
            if name in self.from_imports:
                module, original = self.from_imports[name]
                return f"{module}.{original}" if module else original
            return name
        elif isinstance(node.func, ast.Attribute):
            return ast.unparse(node.func)
        return ""
    
    def _get_var_name(self, node: ast.AST) -> Optional[str]:
        """Get variable name from various node types."""
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            # For chained attributes, return the full path
            return ast.unparse(node)
        return None
    
    def _is_llm_call(self, call_name: str) -> bool:
        """Check if a call is an LLM API call."""
        # Check exact matches
        if call_name in LLM_CALL_PATTERNS:
            return True
        # Check suffix matches (for client.method patterns)
        for pattern in LLM_CALL_PATTERNS:
            if call_name.endswith(pattern.split('.')[-1]) and '.' in call_name:
                return True
        return False
    
    def _is_tainted_expr(self, node: ast.AST) -> bool:
        """Check if an expression involves tainted data."""
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        elif isinstance(node, ast.Attribute):
            # Check if base is tainted
            base = self._get_var_name(node.value)
            if base and base in self.tainted:
                return True
            # Check full attribute path
            full_name = ast.unparse(node)
            return any(t in full_name for t in self.tainted)
        elif isinstance(node, ast.Subscript):
            base = self._get_var_name(node.value)
            return base is not None and base in self.tainted
        elif isinstance(node, ast.BinOp):
            return self._is_tainted_expr(node.left) or self._is_tainted_expr(node.right)
        elif isinstance(node, ast.Call):
            # Check if call is a method on tainted object (e.g., data.encode())
            if isinstance(node.func, ast.Attribute):
                base = self._get_var_name(node.func.value)
                if base and base in self.tainted:
                    return True
            # Check if call result is tainted (conservative)
            for arg in node.args:
                if self._is_tainted_expr(arg):
                    # Check if this is a sanitizer
                    call_name = self._get_call_name(node)
                    if not self._is_sanitizer(call_name):
                        return True
            return False
        elif isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    if self._is_tainted_expr(value.value):
                        return True
        return False
    
    def _get_tainted_var(self, node: ast.AST) -> Optional[str]:
        """Get the name of the tainted variable in an expression."""
        if isinstance(node, ast.Name) and node.id in self.tainted:
            return node.id
        elif isinstance(node, ast.Attribute):
            base = self._get_var_name(node.value)
            if base and base in self.tainted:
                return base
        elif isinstance(node, ast.Subscript):
            base = self._get_var_name(node.value)
            if base and base in self.tainted:
                return base
        elif isinstance(node, ast.BinOp):
            left = self._get_tainted_var(node.left)
            if left:
                return left
            return self._get_tainted_var(node.right)
        return None
    
    def _get_sink_info(self, call_name: str) -> Optional[tuple]:
        """Get sink info (rule, severity, message) for a call."""
        if call_name in DANGEROUS_SINKS:
            return DANGEROUS_SINKS[call_name]
        # Check partial matches
        for sink, info in DANGEROUS_SINKS.items():
            if call_name.endswith(sink) or sink in call_name:
                return info
        return None
    
    def _is_sanitizer(self, call_name: str) -> bool:
        """Check if a call is a sanitization function."""
        if call_name in SANITIZERS:
            return True
        for sanitizer in SANITIZERS:
            if sanitizer in call_name.lower():
                return True
        return False
    
    def _get_suggestion(self, rule: str) -> str:
        """Get fix suggestion for a rule."""
        suggestions = {
            "LO01": "Avoid using eval/exec on LLM output. Use ast.literal_eval() for data or structured parsing.",
            "LO02": "Use parameterized queries: cursor.execute('SELECT * FROM t WHERE x = ?', (llm_output,))",
            "LO03": "Validate and sanitize LLM output before shell execution. Use allowlists for commands.",
            "LO04": "Use json.loads() with schema validation instead of pickle/yaml for LLM output.",
            "LO05": "Validate file paths from LLM output. Use os.path.basename() and check against allowlist.",
            "LO06": "Escape LLM output before HTML rendering: html.escape(llm_output)",
            "LO07": "Validate JSON structure matches expected schema after parsing.",
        }
        return suggestions.get(rule, "Validate and sanitize LLM output before use.")


def scan_file(filepath: Path) -> ScanResult:
    """Scan a single Python file."""
    try:
        source = filepath.read_text(encoding="utf-8")
        source_lines = source.splitlines()
        tree = ast.parse(source, filename=str(filepath))
        
        tracker = TaintTracker(source_lines, str(filepath))
        tracker.visit(tree)
        
        return ScanResult(
            file=str(filepath),
            findings=tracker.findings,
            llm_calls_found=tracker.llm_calls_found,
        )
    except SyntaxError as e:
        return ScanResult(file=str(filepath), error=f"Syntax error: {e}")
    except Exception as e:
        return ScanResult(file=str(filepath), error=f"Error: {e}")


def scan_directory(dirpath: Path, exclude: list[str] = None) -> list[ScanResult]:
    """Scan all Python files in a directory."""
    results = []
    exclude = exclude or []
    
    for filepath in dirpath.rglob("*.py"):
        rel_path = str(filepath.relative_to(dirpath))
        if any(excl in rel_path for excl in exclude):
            continue
        if any(part.startswith('.') or part in ('venv', 'env', '__pycache__', 'node_modules')
               for part in filepath.parts):
            continue
        
        results.append(scan_file(filepath))
    
    return results


def calculate_score(findings: list[Finding]) -> int:
    """Calculate security score (0-100, 100 is perfect)."""
    if not findings:
        return 100
    
    severity_weights = {
        CRITICAL: 30,
        HIGH: 18,
        MEDIUM: 10,
        LOW: 4,
        INFO: 0,
    }
    
    penalty = sum(severity_weights.get(f.severity, 0) for f in findings)
    return max(0, 100 - penalty)


def grade_from_score(score: int) -> str:
    """Convert score to letter grade."""
    if score >= 90:
        return "A"
    elif score >= 75:
        return "B"
    elif score >= 60:
        return "C"
    elif score >= 40:
        return "D"
    else:
        return "F"


def format_output(results: list[ScanResult], output_format: str, verbose: bool = False) -> str:
    """Format scan results."""
    all_findings = [f for r in results for f in r.findings]
    total_llm_calls = sum(r.llm_calls_found for r in results)
    errors = [r for r in results if r.error]
    
    if output_format == "json":
        return json.dumps({
            "files_scanned": len(results),
            "llm_calls_found": total_llm_calls,
            "total_findings": len(all_findings),
            "score": calculate_score(all_findings),
            "grade": grade_from_score(calculate_score(all_findings)),
            "findings_by_severity": {
                sev: len([f for f in all_findings if f.severity == sev])
                for sev in [CRITICAL, HIGH, MEDIUM, LOW, INFO]
            },
            "findings": [
                {
                    "file": f.file,
                    "line": f.line,
                    "rule": f.rule,
                    "severity": f.severity,
                    "message": f.message,
                    "llm_source": f.llm_source,
                    "sink": f.sink,
                    "suggestion": f.suggestion,
                }
                for f in sorted(all_findings, key=lambda x: (x.file, x.line))
            ],
            "errors": [{"file": r.file, "error": r.error} for r in errors],
        }, indent=2)
    
    # Text output
    lines = []
    lines.append("=" * 70)
    lines.append("llmoutput - LLM Output Sanitization Checker")
    lines.append("=" * 70)
    lines.append(f"Files scanned: {len(results)}")
    lines.append(f"LLM API calls found: {total_llm_calls}")
    lines.append(f"Unsafe output uses: {len(all_findings)}")
    
    score = calculate_score(all_findings)
    grade = grade_from_score(score)
    lines.append(f"Security Score: {score}/100 (Grade: {grade})")
    lines.append("")
    
    sev_counts = {sev: len([f for f in all_findings if f.severity == sev])
                  for sev in [CRITICAL, HIGH, MEDIUM, LOW, INFO]}
    if any(sev_counts.values()):
        lines.append("Findings by severity:")
        for sev, count in sev_counts.items():
            if count > 0:
                lines.append(f"  {sev}: {count}")
        lines.append("")
    
    # Group by file
    findings_by_file: dict[str, list[Finding]] = {}
    for f in all_findings:
        findings_by_file.setdefault(f.file, []).append(f)
    
    for filepath, findings in sorted(findings_by_file.items()):
        lines.append("-" * 70)
        lines.append(f"📄 {filepath}")
        lines.append("")
        
        for f in sorted(findings, key=lambda x: x.line):
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}.get(f.severity, "⚪")
            lines.append(f"  {icon} Line {f.line}: [{f.rule}] {f.severity}")
            lines.append(f"     {f.message}")
            if f.llm_source:
                lines.append(f"     Source: {f.llm_source}")
            if f.sink:
                lines.append(f"     Sink: {f.sink}")
            if f.suggestion:
                lines.append(f"     Fix: {f.suggestion}")
            lines.append("")
    
    if errors:
        lines.append("-" * 70)
        lines.append("⚠️ Errors:")
        for r in errors:
            lines.append(f"  {r.file}: {r.error}")
        lines.append("")
    
    lines.append("=" * 70)
    if grade in ("D", "F"):
        lines.append("⚠️  LLM output used unsafely - sanitize before dangerous operations!")
    elif total_llm_calls > 0 and len(all_findings) == 0:
        lines.append("✅ LLM output appears to be handled safely.")
    elif total_llm_calls == 0:
        lines.append("ℹ️  No LLM API calls detected in scanned files.")
    else:
        lines.append("⚠️  Some issues found - review LLM output handling.")
    
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="LLM Output Sanitization Checker - detects unsafe use of LLM responses",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  llmoutput app.py
  llmoutput src/
  llmoutput . --format json
  llmoutput . --check --min-score 70
        """,
    )
    parser.add_argument("path", nargs="?", default=".", help="File or directory to scan")
    parser.add_argument("--format", "-f", choices=["text", "json"], default="text")
    parser.add_argument("--check", action="store_true", help="Exit 1 if score below threshold")
    parser.add_argument("--min-score", type=int, default=60, help="Minimum score for --check")
    parser.add_argument("--exclude", "-e", action="append", default=[], help="Paths to exclude")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--version", "-V", action="version", version=f"llmoutput {__version__}")
    
    args = parser.parse_args()
    
    path = Path(args.path)
    if not path.exists():
        print(f"Error: Path not found: {args.path}", file=sys.stderr)
        sys.exit(1)
    
    if path.is_file():
        results = [scan_file(path)]
    else:
        results = scan_directory(path, exclude=args.exclude)
    
    if not results:
        print("No Python files found to scan.", file=sys.stderr)
        sys.exit(0)
    
    print(format_output(results, args.format, verbose=args.verbose))
    
    if args.check:
        all_findings = [f for r in results for f in r.findings]
        score = calculate_score(all_findings)
        if score < args.min_score:
            sys.exit(1)


if __name__ == "__main__":
    main()
