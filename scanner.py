"""
Automated Security Code Review Tool
Detects hardcoded credentials, unsafe deserialization, command injection,
and other high-severity vulnerabilities using Python AST analysis.
"""

import ast
import os
import sys
import json
import argparse
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List


@dataclass
class Finding:
    severity: str
    rule: str
    file: str
    line: int
    code: str
    description: str
    remediation: str


@dataclass
class ScanResult:
    total_files: int = 0
    findings: List[Finding] = field(default_factory=list)

    def add(self, f: Finding):
        self.findings.append(f)

    def by_severity(self):
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        return sorted(self.findings, key=lambda f: order.get(f.severity, 9))


# ---------------------------------------------------------------------------
# AST visitor
# ---------------------------------------------------------------------------

class SecurityVisitor(ast.NodeVisitor):
    DANGEROUS_FUNCTIONS = {
        "eval", "exec", "compile", "execfile",
        "os.system", "subprocess.call", "subprocess.Popen",
        "os.popen", "commands.getoutput",
    }

    INSECURE_DESERIALIZERS = {
        "pickle.loads", "pickle.load",
        "yaml.load",           # safe variant is yaml.safe_load
        "marshal.loads",
        "shelve.open",
    }

    HARDCODED_PATTERNS = {
        "password", "passwd", "secret", "api_key", "apikey",
        "token", "auth_token", "access_token", "private_key",
        "aws_secret", "db_password",
    }

    def __init__(self, filename: str):
        self.filename = filename
        self.findings: List[Finding] = []

    # --- helpers ---

    def _add(self, severity, rule, node, description, remediation):
        src = ast.get_source_segment(self._source, node) or ""
        self.findings.append(Finding(
            severity=severity,
            rule=rule,
            file=self.filename,
            line=node.lineno,
            code=src[:120],
            description=description,
            remediation=remediation,
        ))

    # --- visitors ---

    def visit_Assign(self, node):
        """Detect hardcoded credentials in assignments."""
        for target in node.targets:
            name = ""
            if isinstance(target, ast.Name):
                name = target.id.lower()
            elif isinstance(target, ast.Attribute):
                name = target.attr.lower()

            if any(p in name for p in self.HARDCODED_PATTERNS):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    val = node.value.value
                    if len(val) > 4:   # ignore empty/placeholder strings
                        self._add(
                            "CRITICAL", "hardcoded-credential", node,
                            f"Hardcoded secret in variable '{name}'.",
                            "Use environment variables or a secrets manager (e.g. AWS Secrets Manager, Vault).",
                        )
        self.generic_visit(node)

    def visit_Call(self, node):
        """Detect dangerous function calls."""
        func_name = self._resolve_call(node)

        if func_name in self.DANGEROUS_FUNCTIONS:
            self._add(
                "HIGH", "command-injection-risk", node,
                f"Dangerous function '{func_name}' — may allow command injection if user input reaches it.",
                "Avoid shell=True. Use subprocess with a list of args and validate all inputs.",
            )

        if func_name in self.INSECURE_DESERIALIZERS:
            extra = " Use yaml.safe_load() instead." if "yaml" in func_name else ""
            self._add(
                "CRITICAL", "unsafe-deserialization", node,
                f"Unsafe deserialization via '{func_name}'.",
                f"Never deserialize untrusted data with this function.{extra}",
            )

        # Detect subprocess with shell=True
        if func_name in {"subprocess.call", "subprocess.Popen", "subprocess.run"}:
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value:
                    self._add(
                        "HIGH", "shell-injection", node,
                        "subprocess called with shell=True — susceptible to shell injection.",
                        "Pass a list of arguments and set shell=False.",
                    )

        # Detect assert used for auth checks (stripped in optimised bytecode)
        if isinstance(node.func, ast.Name) and node.func.id == "assert":
            pass  # handled in visit_Assert

        self.generic_visit(node)

    def visit_Assert(self, node):
        """Flag assert used as a security gate."""
        self._add(
            "HIGH", "assert-security-check", node,
            "assert used as a security/auth check — disabled when Python runs with -O.",
            "Replace with an explicit if/raise pattern.",
        )
        self.generic_visit(node)

    def visit_Import(self, node):
        """Flag import of known insecure modules."""
        insecure_modules = {"telnetlib", "ftplib", "imaplib", "poplib"}
        for alias in node.names:
            if alias.name in insecure_modules:
                self._add(
                    "MEDIUM", "insecure-module", node,
                    f"Module '{alias.name}' transmits data in plaintext.",
                    "Use an encrypted alternative (e.g. paramiko for SSH, smtplib with TLS).",
                )
        self.generic_visit(node)

    # --- utilities ---

    @staticmethod
    def _resolve_call(node) -> str:
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            parts = []
            cur = node.func
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
            return ".".join(reversed(parts))
        return ""

    def scan(self, source: str):
        self._source = source
        try:
            tree = ast.parse(source)
            self.visit(tree)
        except SyntaxError as e:
            print(f"  [WARN] Syntax error in {self.filename}: {e}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def scan_file(path: Path) -> List[Finding]:
    source = path.read_text(encoding="utf-8", errors="ignore")
    visitor = SecurityVisitor(str(path))
    visitor.scan(source)
    return visitor.findings


def scan_directory(root: Path, extensions=(".py",)) -> ScanResult:
    result = ScanResult()
    for path in root.rglob("*"):
        if path.suffix in extensions and path.is_file():
            result.total_files += 1
            for f in scan_file(path):
                result.add(f)
    return result


# ---------------------------------------------------------------------------
# Reporters
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "CRITICAL": "\033[91m",
    "HIGH":     "\033[93m",
    "MEDIUM":   "\033[94m",
    "LOW":      "\033[92m",
}
RESET = "\033[0m"


def print_report(result: ScanResult):
    findings = result.by_severity()
    print(f"\n{'='*70}")
    print(f"  Security Scan Complete — {result.total_files} file(s) scanned")
    print(f"  Findings: {len(findings)}")
    print(f"{'='*70}\n")
    if not findings:
        print("  \033[92mNo issues found.\033[0m\n")
        return
    for f in findings:
        color = SEVERITY_COLOR.get(f.severity, "")
        print(f"{color}[{f.severity}] {f.rule}{RESET}")
        print(f"  File : {f.file}:{f.line}")
        print(f"  Code : {f.code}")
        print(f"  Issue: {f.description}")
        print(f"  Fix  : {f.remediation}")
        print()


def json_report(result: ScanResult, out_path: Path):
    data = {
        "total_files": result.total_files,
        "total_findings": len(result.findings),
        "findings": [asdict(f) for f in result.by_severity()],
    }
    out_path.write_text(json.dumps(data, indent=2))
    print(f"JSON report written to {out_path}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Static security scanner for Python codebases.")
    parser.add_argument("target", help="File or directory to scan")
    parser.add_argument("--json", metavar="OUT", help="Write JSON report to file")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                        default="HIGH", help="Exit with code 1 if findings >= severity (default: HIGH)")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        sys.exit(f"Error: '{target}' does not exist.")

    if target.is_file():
        result = ScanResult(total_files=1)
        for f in scan_file(target):
            result.add(f)
    else:
        result = scan_directory(target)

    print_report(result)

    if args.json:
        json_report(result, Path(args.json))

    severity_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    threshold = severity_order.index(args.fail_on)
    for f in result.findings:
        if severity_order.index(f.severity) >= threshold:
            sys.exit(1)


if __name__ == "__main__":
    main()
