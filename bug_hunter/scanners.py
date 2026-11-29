"""
Static analysis scanners - Catch-all edition with 15+ scanners.
"""
import subprocess
import json
import tempfile
import os
import re
from pathlib import Path
from typing import Optional
from dataclasses import dataclass
import logging

from bug_hunter.models import CodeIssue, Severity

logger = logging.getLogger(__name__)


@dataclass
class ScanResult:
    issues: list[CodeIssue]
    errors: list[str]
    scanner_name: str


class BaseScanner:
    """Base class for all scanners."""
    
    def __init__(self, config: Optional[dict] = None):
        self.config = config or {}
        self.name = self.__class__.__name__.replace("Scanner", "").lower()
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        raise NotImplementedError
    
    def _run_cmd(self, cmd: list[str], repo_path: Path, timeout: int = 120) -> subprocess.CompletedProcess:
        """Run command with consistent error handling."""
        try:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=repo_path
            )
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"{self.name} scan timed out after {timeout}s")
        except FileNotFoundError:
            raise FileNotFoundError(f"{self.name} not installed")


class RuffScanner(BaseScanner):
    """Ruff linter scanner for Python - fast, comprehensive."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        try:
            cmd = ["ruff", "check", "--output-format=json", str(repo_path)]
            if patterns:
                for p in patterns:
                    cmd.extend(["--include", p])
            
            result = self._run_cmd(cmd, repo_path, timeout=120)
            
            if result.stdout:
                try:
                    for item in json.loads(result.stdout):
                        issues.append(CodeIssue(
                            file_path=item.get("filename", ""),
                            line_number=item.get("location", {}).get("row", 0),
                            column=item.get("location", {}).get("column", 0),
                            rule_id=item.get("code", ""),
                            message=item.get("message", ""),
                            severity=self._map_severity(item.get("code", "")),
                            tool="ruff",
                            code_snippet=item.get("snippet", ""),
                            suggested_fix=item.get("fix", {}).get("message") if item.get("fix") else None,
                        ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse ruff output: {e}")
            
            if result.stderr and result.returncode not in (0, 1):
                errors.append(f"Ruff stderr: {result.stderr}")
                
        except Exception as e:
            errors.append(f"Ruff scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="ruff")
    
    def _map_severity(self, code: str) -> Severity:
        if code.startswith(("E", "F", "B")):
            return Severity.HIGH
        elif code.startswith(("W", "C", "I", "N", "D", "UP", "SIM", "T20")):
            return Severity.MEDIUM
        return Severity.LOW


class BanditScanner(BaseScanner):
    """Bandit security scanner for Python."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        try:
            cmd = ["bandit", "-r", "-f", "json", str(repo_path)]
            if patterns:
                for p in patterns:
                    cmd.extend(["-i", p])
            
            result = self._run_cmd(cmd, repo_path, timeout=180)
            
            if result.stdout:
                try:
                    for item in json.loads(result.stdout).get("results", []):
                        issues.append(CodeIssue(
                            file_path=item.get("filename", ""),
                            line_number=item.get("line_number", 0),
                            column=item.get("col_offset", 0),
                            rule_id=item.get("test_id", ""),
                            message=item.get("issue_text", ""),
                            severity=self._map_severity(item.get("issue_severity", "")),
                            tool="bandit",
                            code_snippet=item.get("code", ""),
                            confidence=self._map_confidence(item.get("issue_confidence", "")),
                        ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse bandit output: {e}")
            
            if result.stderr and "error" in result.stderr.lower():
                errors.append(f"Bandit stderr: {result.stderr}")
                
        except Exception as e:
            errors.append(f"Bandit scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="bandit")
    
    def _map_severity(self, s: str) -> Severity:
        return {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}.get(s.upper(), Severity.MEDIUM)
    
    def _map_confidence(self, c: str) -> float:
        return {"HIGH": 0.9, "MEDIUM": 0.6, "LOW": 0.3}.get(c.upper(), 0.5)


class SemgrepScanner(BaseScanner):
    """Semgrep - multi-language pattern matching (security, bugs, best practices)."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        try:
            cmd = ["semgrep", "scan", "--json", "--error", "--quiet"]
            rules = self.config.get("semgrep_rules", "auto")
            cmd.extend(["--config=auto"] if rules == "auto" else ["--config", rules])
            if patterns:
                for p in patterns:
                    cmd.extend(["--include", p])
            cmd.append(str(repo_path))
            
            result = self._run_cmd(cmd, repo_path, timeout=300)
            
            if result.stdout:
                try:
                    for item in json.loads(result.stdout).get("results", []):
                        issues.append(CodeIssue(
                            file_path=item.get("path", ""),
                            line_number=item.get("start", {}).get("line", 0),
                            column=item.get("start", {}).get("col", 0),
                            rule_id=item.get("check_id", ""),
                            message=item.get("extra", {}).get("message", ""),
                            severity=self._map_severity(item.get("extra", {}).get("severity", "")),
                            tool="semgrep",
                            code_snippet=item.get("extra", {}).get("lines", ""),
                        ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse semgrep output: {e}")
            
            if result.stderr and "error" in result.stderr.lower():
                errors.append(f"Semgrep stderr: {result.stderr}")
                
        except Exception as e:
            errors.append(f"Semgrep scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="semgrep")
    
    def _map_severity(self, s: str) -> Severity:
        return {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}.get(s.upper(), Severity.MEDIUM)


class ESLintScanner(BaseScanner):
    """ESLint for JavaScript/TypeScript."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        # Check for package.json or eslint config
        if not any((repo_path / f).exists() for f in ["package.json", ".eslintrc", ".eslintrc.js", ".eslintrc.json", "eslint.config.js"]):
            return ScanResult(issues=[], errors=["No ESLint config found"], scanner_name="eslint")
        
        try:
            cmd = ["npx", "eslint", "--format=json", "."]
            if patterns:
                cmd.extend(patterns)
            
            result = self._run_cmd(cmd, repo_path, timeout=180)
            
            if result.stdout:
                try:
                    for file_result in json.loads(result.stdout):
                        for msg in file_result.get("messages", []):
                            issues.append(CodeIssue(
                                file_path=file_result.get("filePath", "").replace(str(repo_path) + "/", ""),
                                line_number=msg.get("line", 0),
                                column=msg.get("column", 0),
                                rule_id=msg.get("ruleId", ""),
                                message=msg.get("message", ""),
                                severity=self._map_severity(msg.get("severity", 1)),
                                tool="eslint",
                            ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse eslint output: {e}")
                    
        except Exception as e:
            errors.append(f"ESLint scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="eslint")
    
    def _map_severity(self, severity: int) -> Severity:
        # ESLint: 2=error, 1=warning
        return Severity.HIGH if severity == 2 else Severity.MEDIUM


class GoLintScanner(BaseScanner):
    """golangci-lint for Go - comprehensive Go linter."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        if not (repo_path / "go.mod").exists():
            return ScanResult(issues=[], errors=["No go.mod found"], scanner_name="golangci-lint")
        
        try:
            cmd = ["golangci-lint", "run", "--out-format=json", "./..."]
            result = self._run_cmd(cmd, repo_path, timeout=300)
            
            if result.stdout:
                try:
                    data = json.loads(result.stdout)
                    for issue in data.get("Issues", []):
                        issues.append(CodeIssue(
                            file_path=issue.get("Pos", {}).get("Filename", "").replace(str(repo_path) + "/", ""),
                            line_number=issue.get("Pos", {}).get("Line", 0),
                            column=issue.get("Pos", {}).get("Column", 0),
                            rule_id=issue.get("FromLinter", ""),
                            message=issue.get("Text", ""),
                            severity=self._map_severity(issue.get("Severity", "")),
                            tool="golangci-lint",
                            code_snippet=issue.get("SourceLines", ""),
                        ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse golangci-lint output: {e}")
                    
        except Exception as e:
            errors.append(f"golangci-lint scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="golangci-lint")
    
    def _map_severity(self, s: str) -> Severity:
        return {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}.get(s.upper(), Severity.MEDIUM)


class ClippyScanner(BaseScanner):
    """Clippy for Rust - catches common mistakes."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        if not (repo_path / "Cargo.toml").exists():
            return ScanResult(issues=[], errors=["No Cargo.toml found"], scanner_name="clippy")
        
        try:
            cmd = ["cargo", "clippy", "--message-format=json", "--", "-D", "warnings"]
            result = self._run_cmd(cmd, repo_path, timeout=300)
            
            for line in result.stdout.strip().split("\n"):
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                    if msg.get("reason") == "compiler-message":
                        for span in msg.get("message", {}).get("spans", []):
                            issues.append(CodeIssue(
                                file_path=span.get("file_name", "").replace(str(repo_path) + "/", ""),
                                line_number=span.get("line_start", 0),
                                column=span.get("column_start", 0),
                                rule_id=msg.get("message", {}).get("code", {}).get("code", ""),
                                message=msg.get("message", {}).get("message", ""),
                                severity=self._map_severity(msg.get("message", {}).get("level", "")),
                                tool="clippy",
                            ))
                except json.JSONDecodeError:
                    continue
                    
        except Exception as e:
            errors.append(f"Clippy scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="clippy")
    
    def _map_severity(self, level: str) -> Severity:
        return {"error": Severity.HIGH, "warning": Severity.MEDIUM}.get(level.lower(), Severity.LOW)


class ShellCheckScanner(BaseScanner):
    """ShellCheck for shell scripts."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        # Find shell scripts
        scripts = list(repo_path.rglob("*.sh")) + list(repo_path.rglob("*.bash")) + list(repo_path.rglob("*.zsh"))
        if not scripts:
            return ScanResult(issues=[], errors=["No shell scripts found"], scanner_name="shellcheck")
        
        try:
            for script in scripts:
                if patterns and not any(self._match(script, p) for p in patterns):
                    continue
                cmd = ["shellcheck", "--format=json", str(script)]
                result = self._run_cmd(cmd, repo_path, timeout=60)
                
                if result.stdout:
                    try:
                        for item in json.loads(result.stdout):
                            issues.append(CodeIssue(
                                file_path=str(script).replace(str(repo_path) + "/", ""),
                                line_number=item.get("line", 0),
                                column=item.get("column", 0),
                                rule_id=f"SC{item.get('code', '')}",
                                message=item.get("message", ""),
                                severity=self._map_severity(item.get("level", "")),
                                tool="shellcheck",
                            ))
                    except json.JSONDecodeError:
                        pass
                        
        except Exception as e:
            errors.append(f"ShellCheck scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="shellcheck")
    
    def _map_severity(self, level: str) -> Severity:
        return {"error": Severity.HIGH, "warning": Severity.MEDIUM, "info": Severity.LOW, "style": Severity.LOW}.get(level.lower(), Severity.MEDIUM)
    
    def _match(self, path: Path, pattern: str) -> bool:
        import fnmatch
        return fnmatch.fnmatch(str(path), pattern)


class HadolintScanner(BaseScanner):
    """Hadolint for Dockerfiles."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        dockerfiles = list(repo_path.rglob("Dockerfile*")) + list(repo_path.rglob("*.dockerfile"))
        if not dockerfiles:
            return ScanResult(issues=[], errors=["No Dockerfiles found"], scanner_name="hadolint")
        
        try:
            for df in dockerfiles:
                if patterns and not any(self._match(df, p) for p in patterns):
                    continue
                cmd = ["hadolint", "--format=json", str(df)]
                result = self._run_cmd(cmd, repo_path, timeout=60)
                
                if result.stdout:
                    try:
                        for item in json.loads(result.stdout):
                            issues.append(CodeIssue(
                                file_path=str(df).replace(str(repo_path) + "/", ""),
                                line_number=item.get("line", 0),
                                column=0,
                                rule_id=f"DL{item.get('code', '')}",
                                message=item.get("message", ""),
                                severity=self._map_severity(item.get("level", "")),
                                tool="hadolint",
                            ))
                    except json.JSONDecodeError:
                        pass
                        
        except Exception as e:
            errors.append(f"Hadolint scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="hadolint")
    
    def _map_severity(self, level: str) -> Severity:
        return {"error": Severity.HIGH, "warning": Severity.MEDIUM, "info": Severity.LOW, "style": Severity.LOW}.get(level.lower(), Severity.MEDIUM)
    
    def _match(self, path: Path, pattern: str) -> bool:
        import fnmatch
        return fnmatch.fnmatch(str(path), pattern)


class GitLeaksScanner(BaseScanner):
    """GitLeaks - secret detection in git history and code."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        try:
            cmd = ["gitleaks", "detect", "--source", str(repo_path), "--report-format", "json", "--no-git"]
            result = self._run_cmd(cmd, repo_path, timeout=180)
            
            if result.stdout:
                try:
                    for item in json.loads(result.stdout):
                        issues.append(CodeIssue(
                            file_path=item.get("File", "").replace(str(repo_path) + "/", ""),
                            line_number=item.get("StartLine", 0),
                            column=0,
                            rule_id=item.get("RuleID", ""),
                            message=f"Secret detected: {item.get('Description', '')}",
                            severity=Severity.CRITICAL,
                            tool="gitleaks",
                            code_snippet=item.get("Secret", "")[:50] + "..." if item.get("Secret") else "",
                        ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse gitleaks output: {e}")
                    
        except Exception as e:
            errors.append(f"GitLeaks scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="gitleaks")


class TruffleHogScanner(BaseScanner):
    """TruffleHog - secret scanning with verification."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        try:
            cmd = ["trufflehog", "filesystem", "--json", str(repo_path)]
            result = self._run_cmd(cmd, repo_path, timeout=180)
            
            for line in result.stdout.strip().split("\n"):
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    issues.append(CodeIssue(
                        file_path=item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("file", "").replace(str(repo_path) + "/", ""),
                        line_number=item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("line", 0),
                        column=0,
                        rule_id=item.get("DetectorType", ""),
                        message=f"Verified secret: {item.get('Detector', '')}",
                        severity=Severity.CRITICAL,
                        tool="trufflehog",
                        confidence=1.0 if item.get("Verified") else 0.5,
                    ))
                except json.JSONDecodeError:
                    continue
                    
        except Exception as e:
            errors.append(f"TruffleHog scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="trufflehog")


class PipAuditScanner(BaseScanner):
    """pip-audit - Python dependency vulnerability scanning."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        req_files = list(repo_path.rglob("requirements*.txt")) + list(repo_path.rglob("pyproject.toml")) + list(repo_path.rglob("Pipfile"))
        if not req_files:
            return ScanResult(issues=[], errors=["No Python dependency files found"], scanner_name="pip-audit")
        
        try:
            cmd = ["pip-audit", "--format=json", "--desc"]
            result = self._run_cmd(cmd, repo_path, timeout=120)
            
            if result.stdout:
                try:
                    for item in json.loads(result.stdout):
                        for vuln in item.get("vulns", []):
                            issues.append(CodeIssue(
                                file_path=item.get("name", ""),
                                line_number=0,
                                column=0,
                                rule_id=vuln.get("id", ""),
                                message=f"Vulnerable dependency {item.get('name', '')} {item.get('version', '')}: {vuln.get('description', '')}",
                                severity=self._map_severity(vuln.get("severity", "")),
                                tool="pip-audit",
                                confidence=0.9,
                            ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse pip-audit output: {e}")
                    
        except Exception as e:
            errors.append(f"pip-audit scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="pip-audit")
    
    def _map_severity(self, s: str) -> Severity:
        return {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}.get(s.upper(), Severity.HIGH)


class NpmAuditScanner(BaseScanner):
    """npm audit - Node.js dependency vulnerability scanning."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        if not (repo_path / "package.json").exists():
            return ScanResult(issues=[], errors=["No package.json found"], scanner_name="npm-audit")
        
        try:
            cmd = ["npm", "audit", "--json"]
            result = self._run_cmd(cmd, repo_path, timeout=120)
            
            if result.stdout:
                try:
                    data = json.loads(result.stdout)
                    for name, vuln in data.get("vulnerabilities", {}).items():
                        issues.append(CodeIssue(
                            file_path="package.json",
                            line_number=0,
                            column=0,
                            rule_id=vuln.get("via", [{}])[0].get("title", "") if vuln.get("via") else "",
                            message=f"Vulnerable dependency {name}: {vuln.get('overview', '')}",
                            severity=self._map_severity(vuln.get("severity", "")),
                            tool="npm-audit",
                        ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse npm audit output: {e}")
                    
        except Exception as e:
            errors.append(f"npm audit scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="npm-audit")
    
    def _map_severity(self, s: str) -> Severity:
        return {"critical": Severity.CRITICAL, "high": Severity.HIGH, "moderate": Severity.MEDIUM, "low": Severity.LOW}.get(s.lower(), Severity.HIGH)


class GoVulnCheckScanner(BaseScanner):
    """govulncheck - Go vulnerability scanning."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        if not (repo_path / "go.mod").exists():
            return ScanResult(issues=[], errors=["No go.mod found"], scanner_name="govulncheck")
        
        try:
            cmd = ["govulncheck", "-json", "./..."]
            result = self._run_cmd(cmd, repo_path, timeout=120)
            
            for line in result.stdout.strip().split("\n"):
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    if item.get("message"):
                        issues.append(CodeIssue(
                            file_path=item.get("module", ""),
                            line_number=0,
                            column=0,
                            rule_id=item.get("osv", {}).get("id", ""),
                            message=f"Go vulnerability: {item.get('message', '')}",
                            severity=Severity.HIGH,
                            tool="govulncheck",
                        ))
                except json.JSONDecodeError:
                    continue
                    
        except Exception as e:
            errors.append(f"govulncheck scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="govulncheck")


class CheckovScanner(BaseScanner):
    """Checkov - IaC/Terraform/CloudFormation/K8s security scanning."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        iac_files = list(repo_path.rglob("*.tf")) + list(repo_path.rglob("*.tfvars")) + \
                    list(repo_path.rglob("*.yaml")) + list(repo_path.rglob("*.yml")) + \
                    list(repo_path.rglob("*.json"))
        
        if not iac_files:
            return ScanResult(issues=[], errors=["No IaC files found"], scanner_name="checkov")
        
        try:
            cmd = ["checkov", "-d", str(repo_path), "--output", "json", "--quiet"]
            result = self._run_cmd(cmd, repo_path, timeout=180)
            
            if result.stdout:
                try:
                    data = json.loads(result.stdout)
                    for check in data.get("results", {}).get("failed_checks", []):
                        issues.append(CodeIssue(
                            file_path=check.get("file_path", "").replace(str(repo_path) + "/", ""),
                            line_number=check.get("file_line_range", [0, 0])[0],
                            column=0,
                            rule_id=check.get("check_id", ""),
                            message=check.get("check_name", ""),
                            severity=self._map_severity(check.get("severity", "")),
                            tool="checkov",
                        ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse checkov output: {e}")
                    
        except Exception as e:
            errors.append(f"Checkov scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="checkov")
    
    def _map_severity(self, s: str) -> Severity:
        return {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}.get(s.upper(), Severity.MEDIUM)


class TrivyScanner(BaseScanner):
    """Trivy - comprehensive security scanner (containers, fs, git, k8s)."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        try:
            cmd = ["trivy", "fs", "--format", "json", "--severity", "HIGH,CRITICAL", str(repo_path)]
            result = self._run_cmd(cmd, repo_path, timeout=300)
            
            if result.stdout:
                try:
                    data = json.loads(result.stdout)
                    for result_item in data.get("Results", []):
                        for vuln in result_item.get("Vulnerabilities", []):
                            issues.append(CodeIssue(
                                file_path=result_item.get("Target", "").replace(str(repo_path) + "/", ""),
                                line_number=0,
                                column=0,
                                rule_id=vuln.get("VulnerabilityID", ""),
                                message=f"{vuln.get('PkgName', '')} {vuln.get('InstalledVersion', '')}: {vuln.get('Title', '')}",
                                severity=self._map_severity(vuln.get("Severity", "")),
                                tool="trivy",
                            ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse trivy output: {e}")
                    
        except Exception as e:
            errors.append(f"Trivy scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="trivy")
    
    def _map_severity(self, s: str) -> Severity:
        return {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}.get(s.upper(), Severity.HIGH)


class RadonScanner(BaseScanner):
    """Radon - Python code complexity metrics."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        py_files = list(repo_path.rglob("*.py"))
        if not py_files:
            return ScanResult(issues=[], errors=["No Python files found"], scanner_name="radon")
        
        try:
            # Cyclomatic complexity
            cmd = ["radon", "cc", "--json", "-s", "-nc", str(repo_path)]
            result = self._run_cmd(cmd, repo_path, timeout=60)
            
            if result.stdout:
                try:
                    for file_path, funcs in json.loads(result.stdout).items():
                        for func in funcs:
                            if func.get("complexity", 0) > 10:  # Threshold
                                issues.append(CodeIssue(
                                    file_path=file_path.replace(str(repo_path) + "/", ""),
                                    line_number=func.get("lineno", 0),
                                    column=0,
                                    rule_id="CC001",
                                    message=f"High cyclomatic complexity ({func.get('complexity')}) in {func.get('name', '')}",
                                    severity=Severity.MEDIUM if func.get("complexity", 0) < 20 else Severity.HIGH,
                                    tool="radon",
                                ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse radon cc output: {e}")
            
            # Maintainability index
            cmd = ["radon", "mi", "--json", str(repo_path)]
            result = self._run_cmd(cmd, repo_path, timeout=60)
            
            if result.stdout:
                try:
                    for file_path, mi in json.loads(result.stdout).items():
                        if mi.get("mi", 100) < 20:  # Low maintainability
                            issues.append(CodeIssue(
                                file_path=file_path.replace(str(repo_path) + "/", ""),
                                line_number=0,
                                column=0,
                                rule_id="MI001",
                                message=f"Low maintainability index ({mi.get('mi', 0):.1f})",
                                severity=Severity.MEDIUM,
                                tool="radon",
                            ))
                except json.JSONDecodeError as e:
                    errors.append(f"Failed to parse radon mi output: {e}")
                    
        except Exception as e:
            errors.append(f"Radon scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="radon")


class VultureScanner(BaseScanner):
    """Vulture - dead code detection for Python."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        try:
            cmd = ["vulture", str(repo_path), "--min-confidence", "80", "--sort-by-size"]
            result = self._run_cmd(cmd, repo_path, timeout=120)
            
            for line in result.stdout.strip().split("\n"):
                if not line or ":" not in line:
                    continue
                # Format: path:line: message
                parts = line.split(":", 2)
                if len(parts) >= 3:
                    issues.append(CodeIssue(
                        file_path=parts[0].replace(str(repo_path) + "/", ""),
                        line_number=int(parts[1]) if parts[1].isdigit() else 0,
                        column=0,
                        rule_id="VULTURE",
                        message=parts[2].strip(),
                        severity=Severity.LOW,
                        tool="vulture",
                    ))
                    
        except Exception as e:
            errors.append(f"Vulture scan failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="vulture")


class CompositeScanner:
    """Runs all enabled scanners and combines results."""
    
    SCANNER_CLASSES = {
        "ruff": RuffScanner,
        "bandit": BanditScanner,
        "semgrep": SemgrepScanner,
        "eslint": ESLintScanner,
        "golangci_lint": GoLintScanner,
        "clippy": ClippyScanner,
        "shellcheck": ShellCheckScanner,
        "hadolint": HadolintScanner,
        "gitleaks": GitLeaksScanner,
        "trufflehog": TruffleHogScanner,
        "pip_audit": PipAuditScanner,
        "npm_audit": NpmAuditScanner,
        "govulncheck": GoVulnCheckScanner,
        "checkov": CheckovScanner,
        "trivy": TrivyScanner,
        "radon": RadonScanner,
        "vulture": VultureScanner,
    }
    
    def __init__(self, config: Optional[dict] = None):
        self.config = config or {}
        self.scanners = []
        
        for key, cls in self.SCANNER_CLASSES.items():
            enabled_key = f"enable_{key}"
            if self.config.get(enabled_key, True):
                try:
                    self.scanners.append(cls(self.config))
                except Exception as e:
                    logger.warning(f"Failed to init {key}: {e}")
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> list[ScanResult]:
        results = []
        for scanner in self.scanners:
            logger.info(f"Running {scanner.name}...")
            try:
                result = scanner.scan(repo_path, patterns)
                results.append(result)
                logger.info(f"  Found {len(result.issues)} issues, {len(result.errors)} errors")
            except Exception as e:
                logger.error(f"  Scanner {scanner.name} failed: {e}")
                results.append(ScanResult(issues=[], errors=[str(e)], scanner_name=scanner.name))
        return results
    
    def get_all_issues(self, repo_path: Path, patterns: list[str] = None) -> list[CodeIssue]:
        all_issues = []
        for result in self.scan(repo_path, patterns):
            all_issues.extend(result.issues)
        return all_issues
    
    def get_available_scanners(self) -> list[str]:
        return list(self.SCANNER_CLASSES.keys())
    
    def get_enabled_scanners(self) -> list[str]:
        return [s.name for s in self.scanners]