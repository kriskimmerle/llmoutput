# Contributing to llmoutput

Thank you for your interest in contributing to llmoutput! This document provides guidelines and instructions for contributing.

## Project Mission

llmoutput is a zero-dependency Python static analyzer that detects when LLM output is used in dangerous operations without proper sanitization. We prioritize:

- **Precision over recall** - minimize false positives
- **Zero dependencies** - uses only Python stdlib
- **Taint analysis** - track LLM response flow to dangerous sinks
- **Actionable findings** - clear fixes, not just warnings

## Development Setup

1. **Clone the repository**
   ```bash
   git clone https://github.com/kriskimmerle/llmoutput.git
   cd llmoutput
   ```

2. **Install development dependencies**
   ```bash
   pip install pytest ruff
   ```

3. **Run tests**
   ```bash
   python -m pytest test_llmoutput.py -v
   ```

4. **Lint the code**
   ```bash
   ruff check llmoutput.py test_llmoutput.py
   ```

## Adding New Detection Rules

To add a new security check:

1. **Identify the pattern**
   - What dangerous sink can receive unsanitized LLM output?
   - Is this pattern already covered by LO01-LO07?
   - Does it produce false positives?

2. **Choose a rule ID**
   - Use the next available LO## number (current range: LO01-LO07)
   - Update the README.md table with the new rule

3. **Implement the check**
   - Add the sink to `DANGEROUS_SINKS` dict in `llmoutput.py`
   - Use tuple format: `"sink_name": ("LO##", SEVERITY, "description")`
   - Provide clear error messages and fix suggestions

4. **Write tests**
   - Add test cases to `test_llmoutput.py`
   - Test both positive (should detect) and negative (should not detect) cases
   - Include sanitization patterns that should NOT trigger

5. **Update documentation**
   - Add the rule to README.md detection rules table
   - Include severity, description, and example

### Current Detection Rules

| Rule | Severity | Description |
|------|----------|-------------|
| **LO01** | CRITICAL | LLM output in eval/exec/compile |
| **LO02** | CRITICAL | LLM output in SQL queries |
| **LO03** | CRITICAL/HIGH | LLM output in shell commands |
| **LO04** | CRITICAL | LLM output in pickle/yaml deserialization |
| **LO05** | HIGH/MEDIUM | LLM output in file paths |
| **LO06** | HIGH/MEDIUM | LLM output in HTML templates |
| **LO07** | LOW | LLM output parsed as JSON (informational) |

### Example Rule Implementation

```python
# In DANGEROUS_SINKS dictionary:
DANGEROUS_SINKS = {
    # ...existing rules...
    
    # LO08: Example new sink
    "dangerous_function": ("LO08", HIGH, "LLM output in dangerous_function() - needs validation"),
}
```

### Example Test Case

```python
def test_lo08_dangerous_function():
    """Test LO08: Dangerous function with LLM output."""
    code = '''
import openai

response = openai.chat.completions.create(
    model="gpt-4",
    messages=[{"role": "user", "content": "hello"}]
)
content = response.choices[0].message.content
dangerous_function(content)  # Should flag this
'''
    result = scan_code(code, "test.py")
    assert len(result.findings) >= 1
    assert any(f.rule == "LO08" for f in result.findings)
```

## Code Style

- **Follow PEP 8** - use `ruff` for linting
- **Type hints** - use modern type hints (e.g., `list[str]` not `List[str]`)
- **Comments** - explain *why*, not *what*
- **Docstrings** - required for public methods

## Testing Guidelines

- **Test coverage** - aim for >90% coverage of new code
- **Test taint flow** - ensure variable tracking works across assignments
- **Test safe patterns** - verify sanitization patterns don't trigger false positives
- **Real-world code** - use realistic LLM integration examples

Run tests:
```bash
python -m pytest test_llmoutput.py -v
```

Run with coverage:
```bash
python -m pytest test_llmoutput.py --cov=llmoutput --cov-report=term-missing
```

## Taint Analysis Improvements

llmoutput uses taint analysis to track LLM output flow. Contributions that improve tracking are especially valuable:

- **Better variable tracking** - handle more assignment patterns
- **Function call tracking** - track tainted data through function arguments
- **Sanitization detection** - recognize more safe patterns
- **Flow-sensitive analysis** - understand control flow better

## Commit Guidelines

- **Clear messages** - describe what and why
- **One logical change per commit**
- **Reference issues** - use "Fixes #123" in commit messages

Example:
```
Add LO08: Detect LLM output in dangerous_function()

LLM output used in dangerous_function() without validation can lead
to X vulnerability. This check catches that pattern and suggests
safe_alternative() instead.

Fixes #123
```

## Pull Request Process

1. **Fork the repository** and create a feature branch
   ```bash
   git checkout -b feature/add-lo08-rule
   ```

2. **Make your changes**
   - Implement the feature or fix
   - Write tests
   - Update documentation

3. **Test locally**
   ```bash
   python -m pytest test_llmoutput.py -v
   ruff check llmoutput.py test_llmoutput.py
   ```

4. **Submit a pull request**
   - Describe the change and motivation
   - Reference any related issues
   - Include example code that triggers the rule

5. **Respond to feedback**
   - Address review comments
   - Update tests or documentation as needed

## What to Contribute

### High-priority contributions
- **New dangerous sinks** for LLM output (LO08+)
- **Better taint tracking** - handle more variable flow patterns
- **False positive fixes** - improve precision
- **New LLM client patterns** - support more libraries

### Medium-priority
- **IDE integrations** - VS Code, PyCharm plugins
- **CI/CD examples** - GitHub Actions, GitLab CI, etc.
- **Safe pattern detection** - recognize more sanitization patterns
- **Performance improvements** - faster scanning

### Not currently needed
- External dependencies (keep it zero-dependency)
- Rewrites or major refactors (focus on incremental improvements)
- Style-only changes (functional improvements preferred)

## Questions or Ideas?

- **Open an issue** on GitHub for discussion
- **Check existing issues** to avoid duplicates
- **Search closed PRs** - your idea may have been discussed before

## Code of Conduct

Be respectful, inclusive, and constructive. We're all here to build better tools.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

Thank you for helping make LLM integrations safer! 🛡️
