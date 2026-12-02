"""Tests for bug_hunter/models.py - list-based repos with CodeIssue persistence."""
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from bug_hunter.models import (
    BugHuntState,
    CodeIssue,
    GitHubIssue,
    IssueStatus,
    RepoConfig,
    RepoState,
    Severity,
)


def test_codeissue_creation():
    """Test CodeIssue creation with all fields."""
    issue = CodeIssue(
        file_path="src/main.py",
        line_number=42,
        column=10,
        rule_id="PY-SEC-001",
        message="Hardcoded password",
        severity=Severity.HIGH,
        tool="semgrep",
    )
    assert issue.file_path == "src/main.py"
    assert issue.line_number == 42
    assert issue.column == 10
    assert issue.rule_id == "PY-SEC-001"
    assert issue.message == "Hardcoded password"
    assert issue.tool == "semgrep"
    assert issue.severity == Severity.HIGH
    # fingerprint is a computed property
    assert len(issue.fingerprint) == 16
    assert issue.location_key == "src/main.py:42:PY-SEC-001"


def test_codeissue_severity_from_string():
    """Test CodeIssue severity conversion from string."""
    issue = CodeIssue(
        file_path="src/main.py",
        line_number=42,
        column=10,
        rule_id="PY-SEC-001",
        message="Hardcoded password",
        severity="high",
        tool="semgrep",
    )
    assert issue.severity == Severity.HIGH


def test_codeissue_to_dict():
    """Test CodeIssue serialization."""
    issue = CodeIssue(
        file_path="src/main.py",
        line_number=42,
        column=10,
        rule_id="PY-SEC-001",
        message="Hardcoded password",
        severity=Severity.HIGH,
        tool="semgrep",
    )
    data = issue.to_dict()
    assert data["file_path"] == "src/main.py"
    assert data["line_number"] == 42
    assert data["column"] == 10
    assert data["rule_id"] == "PY-SEC-001"
    assert data["message"] == "Hardcoded password"
    assert data["tool"] == "semgrep"
    assert data["severity"] == "high"
    assert "fingerprint" not in data  # fingerprint is computed


def test_codeissue_from_dict():
    """Test CodeIssue deserialization."""
    data = {
        "file_path": "src/main.py",
        "line_number": 42,
        "column": 10,
        "rule_id": "PY-SEC-001",
        "message": "Hardcoded password",
        "tool": "semgrep",
        "severity": "high",
        "code_snippet": "password = 'secret'",
        "suggested_fix": "Use env var",
        "confidence": 0.95,
    }
    issue = CodeIssue.from_dict(data)
    assert issue.file_path == "src/main.py"
    assert issue.line_number == 42
    assert issue.column == 10
    assert issue.rule_id == "PY-SEC-001"
    assert issue.message == "Hardcoded password"
    assert issue.tool == "semgrep"
    assert issue.severity == Severity.HIGH
    assert issue.code_snippet == "password = 'secret'"
    assert issue.suggested_fix == "Use env var"
    assert issue.confidence == 0.95


def test_githubissue_creation():
    """Test GitHubIssue creation."""
    issue = GitHubIssue(
        number=42,
        title="Security issue",
        body="Found a bug",
        labels=["bug", "security", "high"],
        url="https://github.com/owner/repo/issues/42",
        repository="owner/repo",
        source_fingerprint="abc123",
        source_location_key="src/main.py:42:PY-SEC-001",
    )
    assert issue.number == 42
    assert issue.title == "Security issue"
    assert "high" in issue.labels
    assert issue.source_fingerprint == "abc123"


def test_githubissue_defaults():
    """Test GitHubIssue default values."""
    issue = GitHubIssue(
        number=1,
        title="Test",
        body="",
        labels=[],
    )
    assert issue.state == IssueStatus.OPEN
    assert issue.url == ""
    assert issue.repository == ""
    assert issue.source_fingerprint == ""
    assert issue.source_location_key == ""
    assert issue.source_issue is None


def test_repoconfig_creation():
    """Test RepoConfig creation."""
    config = RepoConfig(owner="owner", name="repo")
    assert config.owner == "owner"
    assert config.name == "repo"
    assert config.branches == ["main"]
    assert config.scanners == []
    assert config.auto_fix is False
    assert config.exclusions == []


def test_repoconfig_to_from_dict():
    """Test RepoConfig round-trip."""
    config = RepoConfig(
        owner="owner",
        name="repo",
        branches=["main", "develop"],
        scanners=["semgrep", "bandit"],
        auto_fix=True,
        exclusions=["tests/", "vendor/"],
    )
    data = config.to_dict()
    loaded = RepoConfig.from_dict(data)
    assert loaded.owner == config.owner
    assert loaded.name == config.name
    assert loaded.branches == config.branches
    assert loaded.scanners == config.scanners
    assert loaded.auto_fix == config.auto_fix
    assert loaded.exclusions == config.exclusions


def test_repostate_creation():
    """Test RepoState creation and helpers."""
    repo = RepoState(path="owner/repo", name="repo")
    assert repo.path == "owner/repo"
    assert repo.name == "repo"
    assert repo.repo_full_name == "owner/repo"  # backward compat property
    assert repo.issues == []
    assert repo.open_prs == []
    assert repo.last_scan is None
    assert repo.config is None


def test_repostate_get_issue_by_fingerprint():
    """Test finding CodeIssue by fingerprint."""
    repo = RepoState(path="owner/repo", name="repo")
    issue1 = CodeIssue(
        file_path="src/main.py",
        line_number=42,
        column=10,
        rule_id="PY-SEC-001",
        message="Hardcoded password",
        tool="semgrep",
        severity=Severity.HIGH,
    )
    issue2 = CodeIssue(
        file_path="src/other.py",
        line_number=10,
        column=5,
        rule_id="PY-SEC-002",
        message="SQL injection",
        tool="semgrep",
        severity=Severity.CRITICAL,
    )
    repo.issues = [issue1, issue2]

    found = repo.get_issue_by_fingerprint(issue1.fingerprint)
    assert found is issue1
    assert repo.get_issue_by_fingerprint(issue2.fingerprint) is issue2
    assert repo.get_issue_by_fingerprint("nonexistent") is None


def test_repostate_get_pr_by_fingerprints():
    """Test finding GitHubIssue by source fingerprints."""
    repo = RepoState(path="owner/repo", name="repo")
    issue = GitHubIssue(
        number=5,
        title="Bug",
        body="Body",
        labels=["bug"],
        source_fingerprint="abc123",
    )
    repo.open_prs = [issue]

    found = repo.get_pr_by_fingerprints(["abc123", "def456"])
    assert found is issue
    assert repo.get_pr_by_fingerprints(["nonexistent"]) is None


def test_bughuntstate_creation():
    """Test BugHuntState creation with list-based repos."""
    state = BugHuntState()
    assert state.repos == []
    assert state.config_version == 1
    assert state.last_run is None
    assert state.total_issues == 0
    assert state.fixed_issues == 0


def test_bughuntstate_get_repo():
    """Test getting existing repo from state."""
    state = BugHuntState()
    repo1 = RepoState(path="owner/repo1", name="repo1")
    repo2 = RepoState(path="owner/repo2", name="repo2")
    state.repos = [repo1, repo2]

    found = state.get_repo("owner/repo1")
    assert found is repo1
    assert state.get_repo("owner/repo2") is repo2
    assert state.get_repo("owner/nonexistent") is None


def test_bughuntstate_get_or_create_repo():
    """Test get_or_create_repo creates new repo if not exists."""
    state = BugHuntState()
    repo = state.get_or_create_repo("owner/newrepo")
    assert repo.path == "owner/newrepo"
    assert repo.name == "newrepo"
    assert len(state.repos) == 1
    assert state.repos[0] is repo

    # Second call returns same repo
    repo2 = state.get_or_create_repo("owner/newrepo")
    assert repo2 is repo
    assert len(state.repos) == 1


def test_bughuntstate_remove_repo():
    """Test removing repo from state."""
    state = BugHuntState()
    repo1 = RepoState(path="owner/repo1", name="repo1")
    repo2 = RepoState(path="owner/repo2", name="repo2")
    state.repos = [repo1, repo2]

    assert state.remove_repo("owner/repo1") is True
    assert len(state.repos) == 1
    assert state.repos[0] is repo2
    assert state.remove_repo("owner/nonexistent") is False


def test_bughuntstate_to_dict():
    """Test BugHuntState serialization with list-based repos."""
    state = BugHuntState(config_version=1)
    repo = RepoState(path="owner/repo", name="repo")
    issue = CodeIssue(
        file_path="src/main.py",
        line_number=42,
        column=10,
        rule_id="PY-SEC-001",
        message="Hardcoded password",
        tool="semgrep",
        severity=Severity.HIGH,
    )
    github_issue = GitHubIssue(
        number=5,
        title="Bug",
        body="Body",
        labels=["bug"],
        source_fingerprint=issue.fingerprint,
        source_location_key=issue.location_key,
    )
    repo.issues = [issue]
    repo.open_prs = [github_issue]
    state.repos = [repo]

    data = state.to_dict()
    assert "config_version" in data
    assert "repos" in data
    assert isinstance(data["repos"], list)
    assert len(data["repos"]) == 1
    assert data["repos"][0]["path"] == "owner/repo"
    assert data["repos"][0]["name"] == "repo"
    assert len(data["repos"][0]["issues"]) == 1
    assert data["repos"][0]["issues"][0]["rule_id"] == "PY-SEC-001"
    assert len(data["repos"][0]["open_prs"]) == 1


def test_bughuntstate_from_dict_new_format():
    """Test BugHuntState deserialization from new format list-based dict."""
    data = {
        "config_version": 1,
        "last_run": "2024-01-01T00:00:00",
        "total_issues": 1,
        "fixed_issues": 0,
        "repos": [{
            "path": "owner/repo",
            "name": "repo",
            "issues": [{
                "file_path": "src/main.py",
                "line_number": 42,
                "column": 10,
                "rule_id": "PY-SEC-001",
                "message": "Hardcoded password",
                "tool": "semgrep",
                "severity": "high",
                "code_snippet": "",
                "suggested_fix": None,
                "confidence": 1.0,
            }],
            "open_prs": [{
                "number": 5,
                "title": "Bug",
                "body": "Body",
                "labels": ["bug"],
                "state": "open",
                "url": "",
                "repository": "",
                "created_at": "2024-01-01T00:00:00",
                "updated_at": "2024-01-02T00:00:00",
                "source_fingerprint": "abc123",
                "source_location_key": "src/main.py:42:PY-SEC-001",
                "source_issue": None,
            }],
            "last_scan": "2024-01-01T00:00:00",
            "config": None,
        }],
    }
    state = BugHuntState.from_dict(data)
    assert len(state.repos) == 1
    repo = state.repos[0]
    assert repo.path == "owner/repo"
    assert repo.name == "repo"
    assert len(repo.issues) == 1
    assert repo.issues[0].rule_id == "PY-SEC-001"
    assert len(repo.open_prs) == 1
    assert repo.open_prs[0].number == 5


def test_bughuntstate_from_dict_old_format_migration():
    """Test BugHuntState migration from old dict-based format."""
    data = {
        "version": 1,
        "repos": {
            "owner/repo": {
                "repo_full_name": "owner/repo",
                "known_issues": {
                    "abc123": {
                        "number": 5,
                        "title": "Hardcoded password",
                        "body": "Body",
                        "labels": ["bug", "high"],
                        "state": "open",
                        "url": "https://github.com/owner/repo/issues/5",
                        "repository": "owner/repo",
                        "created_at": "2024-01-01T00:00:00",
                        "updated_at": "2024-01-02T00:00:00",
                        "source_fingerprint": "abc123",
                        "source_location_key": "src/main.py:42:PY-SEC-001",
                    }
                },
                "github_issues": [],
                "open_prs": [],
                "last_scan": "2024-01-01T00:00:00",
                "last_commit_sha": "abc123",
            }
        },
    }
    state = BugHuntState.from_dict(data)
    assert len(state.repos) == 1
    repo = state.repos[0]
    assert repo.path == "owner/repo"
    assert repo.name == "repo"
    assert len(repo.issues) == 1
    assert repo.issues[0].rule_id == "PY-SEC-001"
    assert len(repo.open_prs) == 1
    assert repo.open_prs[0].number == 5


def test_bughuntstate_load_save(tmp_path):
    """Test loading and saving state file."""
    state_file = tmp_path / ".bug_hunt_state.json"
    
    # Create and save state
    state = BugHuntState()
    repo = state.get_or_create_repo("owner/repo")
    issue = CodeIssue(
        file_path="src/main.py",
        line_number=42,
        column=10,
        rule_id="PY-SEC-001",
        message="Hardcoded password",
        tool="semgrep",
        severity=Severity.HIGH,
    )
    repo.issues.append(issue)
    state.save(state_file)
    
    # Load state
    loaded = BugHuntState.load(state_file)
    assert len(loaded.repos) == 1
    assert loaded.repos[0].path == "owner/repo"
    assert len(loaded.repos[0].issues) == 1
    assert loaded.repos[0].issues[0].rule_id == "PY-SEC-001"


def test_bughuntstate_load_nonexistent(tmp_path):
    """Test loading nonexistent state file returns empty state."""
    state_file = tmp_path / "nonexistent.json"
    state = BugHuntState.load(state_file)
    assert state.repos == []
    assert state.config_version == 1


def test_severity_enum():
    """Test Severity enum values."""
    assert Severity.CRITICAL.value == "critical"
    assert Severity.HIGH.value == "high"
    assert Severity.MEDIUM.value == "medium"
    assert Severity.LOW.value == "low"


def test_issue_status_enum():
    """Test IssueStatus enum values."""
    assert IssueStatus.OPEN.value == "open"
    assert IssueStatus.CLOSED.value == "closed"
    assert IssueStatus.FIXED.value == "fixed"


def test_githubissue_to_from_dict():
    """Test GitHubIssue round-trip serialization."""
    issue = GitHubIssue(
        number=5,
        title="Bug",
        body="Body",
        labels=["bug", "high"],
        state=IssueStatus.OPEN,
        url="https://github.com/o/r/issues/5",
        repository="o/r",
        source_fingerprint="abc123",
        source_location_key="src/main.py:42:PY-SEC-001",
    )
    data = issue.to_dict()
    loaded = GitHubIssue.from_dict(data)
    assert loaded.number == issue.number
    assert loaded.title == issue.title
    assert loaded.source_fingerprint == issue.source_fingerprint


def test_repostate_to_from_dict():
    """Test RepoState round-trip serialization."""
    repo = RepoState(path="owner/repo", name="repo")
    issue = CodeIssue(
        file_path="src/main.py",
        line_number=42,
        column=10,
        rule_id="PY-SEC-001",
        message="Hardcoded password",
        tool="semgrep",
        severity=Severity.HIGH,
    )
    github_issue = GitHubIssue(
        number=5,
        title="Bug",
        body="Body",
        labels=["bug"],
        source_fingerprint=issue.fingerprint,
        source_location_key=issue.location_key,
    )
    repo.issues = [issue]
    repo.open_prs = [github_issue]
    repo.last_scan = datetime.now(timezone.utc)
    
    data = repo.to_dict()
    loaded = RepoState.from_dict(data)
    assert loaded.path == repo.path
    assert loaded.name == repo.name
    assert len(loaded.issues) == 1
    assert loaded.issues[0].rule_id == issue.rule_id
    assert len(loaded.open_prs) == 1
    assert loaded.open_prs[0].number == github_issue.number


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
