"""
Tests for scanners module.
"""
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

from bug_hunter.scanners import RuffScanner, BanditScanner, SemgrepScanner, CompositeScanner, ScanResult
from bug_hunter.models import CodeIssue, Severity


class TestRuffScanner:
    def test_scan_success(self, tmp_path):
        # Create a test Python file with issues
        test_file = tmp_path / "test.py"
        test_file.write_text("import os\nprint('hello')\n")
        
        scanner = RuffScanner()
        
        # Mock subprocess.run
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                stdout='[{"filename": "test.py", "location": {"row": 1, "column": 1}, "code": "F401", "message": "Unused import", "snippet": "import os"}]',
                stderr="",
                returncode=1
            )
            result = scanner.scan(tmp_path)
        
        assert len(result.issues) == 1
        assert result.issues[0].rule_id == "F401"
        assert result.issues[0].severity == Severity.HIGH
        assert result.issues[0].tool == "ruff"
        assert len(result.errors) == 0
    
    def test_scan_not_installed(self, tmp_path):
        scanner = RuffScanner()
        with patch("subprocess.run", side_effect=FileNotFoundError()):
            result = scanner.scan(tmp_path)
        assert len(result.errors) == 1
        assert "ruff not installed" in result.errors[0]
    
    def test_severity_mapping(self):
        scanner = RuffScanner()
        assert scanner._map_severity("E501") == Severity.HIGH
        assert scanner._map_severity("F401") == Severity.HIGH
        assert scanner._map_severity("W293") == Severity.MEDIUM
        assert scanner._map_severity("I001") == Severity.MEDIUM


class TestBanditScanner:
    def test_scan_success(self, tmp_path):
        scanner = BanditScanner()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                stdout='{"results": [{"filename": "test.py", "line_number": 10, "col_offset": 5, "test_id": "B101", "issue_text": "Assert used", "issue_severity": "LOW", "issue_confidence": "HIGH", "code": "assert True"}]}',
                stderr="",
                returncode=0
            )
            result = scanner.scan(tmp_path)
        
        assert len(result.issues) == 1
        assert result.issues[0].rule_id == "B101"
        assert result.issues[0].severity == Severity.LOW
        assert result.issues[0].confidence == 0.9
        assert result.issues[0].tool == "bandit"
    
    def test_severity_mapping(self):
        scanner = BanditScanner()
        assert scanner._map_severity("HIGH") == Severity.HIGH
        assert scanner._map_severity("MEDIUM") == Severity.MEDIUM
        assert scanner._map_severity("LOW") == Severity.LOW
    
    def test_confidence_mapping(self):
        scanner = BanditScanner()
        assert scanner._map_confidence("HIGH") == 0.9
        assert scanner._map_confidence("MEDIUM") == 0.6
        assert scanner._map_confidence("LOW") == 0.3


class TestSemgrepScanner:
    def test_scan_success(self, tmp_path):
        scanner = SemgrepScanner()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(
                stdout='{"results": [{"path": "test.py", "start": {"line": 10, "col": 5}, "check_id": "test-rule", "extra": {"message": "Test issue", "severity": "ERROR", "lines": "bad_code()"}}]}',
                stderr="",
                returncode=0
            )
            result = scanner.scan(tmp_path)
        
        assert len(result.issues) == 1
        assert result.issues[0].rule_id == "test-rule"
        assert result.issues[0].severity == Severity.HIGH
        assert result.issues[0].tool == "semgrep"
    
    def test_severity_mapping(self):
        scanner = SemgrepScanner()
        assert scanner._map_severity("ERROR") == Severity.HIGH
        assert scanner._map_severity("WARNING") == Severity.MEDIUM
        assert scanner._map_severity("INFO") == Severity.LOW


class TestCompositeScanner:
    def test_initialization(self):
        # Explicitly disable all scanners except ruff and semgrep
        config = {
            "enable_ruff": True,
            "enable_bandit": False,
            "enable_semgrep": True,
            "enable_eslint": False,
            "enable_golangci_lint": False,
            "enable_clippy": False,
            "enable_shellcheck": False,
            "enable_hadolint": False,
            "enable_gitleaks": False,
            "enable_trufflehog": False,
            "enable_pip_audit": False,
            "enable_npm_audit": False,
            "enable_govulncheck": False,
            "enable_checkov": False,
            "enable_trivy": False,
            "enable_radon": False,
            "enable_vulture": False,
        }
        scanner = CompositeScanner(config)
        assert len(scanner.scanners) == 2
        scanner_names = [s.__class__.__name__ for s in scanner.scanners]
        assert "RuffScanner" in scanner_names
        assert "SemgrepScanner" in scanner_names
        assert "BanditScanner" not in scanner_names


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
