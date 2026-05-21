# Automated Security Code Review Tool

Static security analysis for Python, Java (Spring Boot), and Node.js codebases using Python AST and custom Semgrep rules. Integrates directly into GitHub Actions to block PRs with high-severity findings and post inline remediation annotations.

## What it detects

| Category | Examples |
|---|---|
| Hardcoded credentials | Secrets, API keys, JWT signing keys in source |
| Unsafe deserialization | `pickle.loads`, `yaml.load`, `marshal` |
| Command injection | `eval`, `exec`, `subprocess` with `shell=True` |
| SQL injection | String concatenation in queries (Java, Node.js) |
| JWT vulnerabilities | `none` algorithm, hardcoded secrets, missing verification |
| Path traversal | User input in `fs.readFile`, `path.join` |
| XXE | `XMLInputFactory` without entity disabling |
| Prototype pollution | Dynamic key assignment in JavaScript |
| Insecure randomness | `java.util.Random` for security-sensitive ops |
| CSRF disabled | Spring Security `csrf().disable()` |

## Usage

```bash
pip install -r requirements.txt

# Scan a directory
python scanner.py ./src

# Scan with JSON report
python scanner.py ./src --json results.json

# Exit 1 if any CRITICAL findings (for CI gates)
python scanner.py ./src --fail-on CRITICAL
```

## Semgrep custom rules

```bash
# Run Java Spring Boot rules
semgrep scan --config rules/java-springboot.yml ./src

# Run Node.js rules
semgrep scan --config rules/nodejs.yml ./src

# Run both
semgrep scan --config rules/ ./src
```

## GitHub Actions

The included workflow (`.github/workflows/security-scan.yml`) runs on every PR and push to `main`:

- **AST scan** — Python static analysis, fails on HIGH+ findings
- **Semgrep SAST** — Custom rules for Java and Node.js, posts inline PR annotations
- Scan results uploaded as artifacts for every run

## Example output

```
======================================================================
  Security Scan Complete — 12 file(s) scanned
  Findings: 3
======================================================================

[CRITICAL] hardcoded-credential
  File : src/config.py:14
  Code : AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  Issue: Hardcoded secret in variable 'aws_secret_key'.
  Fix  : Use environment variables or a secrets manager.

[HIGH] unsafe-deserialization
  File : src/utils.py:38
  Code : data = pickle.loads(user_input)
  Issue: Unsafe deserialization via 'pickle.loads'.
  Fix  : Never deserialize untrusted data with this function.
```

## Rules coverage

| Rule file | Framework | Rules |
|---|---|---|
| `rules/java-springboot.yml` | Java Spring Boot | 7 rules |
| `rules/nodejs.yml` | Node.js / Express | 7 rules |
