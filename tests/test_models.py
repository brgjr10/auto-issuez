"""
Tests for bug hunter models.
"""
import pytest
from datetime import datetime

from bug_hunter.models import (
    CodeIssue, GitHubIssue, RepoState, BugHuntState, 
    Severity, IssueStatus
)


class TestCodeIssue:
    def test_fingerprint_generation(self):
        issue = CodeIssue(
            file_path="test.py",
            line_number=10,
            column=5,
            rule_id="E501",
            message="Line too long",
            severity=Severity.MEDIUM,
            tool="ruff"
        )
        assert len(issue.fingerprint) == 16
        assert issue.fingerprint == issue.fingerprint  # deterministic
    
    def test_location_key(self):
        issue = CodeIssue(
            file_path="test.py",
            line_number=10,
            column=5,
            rule_id="E501",
            message="Line too long",
            severity=Severity.MEDIUM,
            tool="ruff"
        )
        assert issue.location_key == "test.py:10:E501"
    
    def test_severity_enum_conversion(self):
        issue = CodeIssue(
            file_path="test.py",
            line_number=10,
            column=5,
            rule_id="E501",
            message="Line too long",
            severity="high",
            tool="ruff"
        )
        assert issue.severity == Severity.HIGH


class TestGitHubIssue:
    def test_to_dict_roundtrip(self):
        issue = GitHubIssue(
            number=123,
            title="Test Issue",
            body="Test body",
            labels=["bug", "automated"],
            state=IssueStatus.OPEN,
            url="https://github.com/owner/repo/issues/123",
            repository="owner/repo",
            created_at=datetime(2024, 1, 1, 12, 0, 0),
            updated_at=datetime(2024, 1, 1, 12, 0, 0),
            source_fingerprint="abc123",
            source_location_key="test.py:10:E501"
        )
        
        data = issue.to_dict()
        restored = GitHubIssue.from_dict(data)
        
        assert restored.number == issue.number
        assert restored.title == issue.title
        assert restored.state == issue.state
        assert restored.source_fingerprint == issue.source_fingerprint


class TestRepoState:
    def test_to_dict_roundtrip(self):
        gh_issue = GitHubIssue(
            number=123,
            title="Test",
            body="Body",
            labels=["bug"],
            state=IssueStatus.OPEN,
            url="https://github.com/owner/repo/issues/123",
            repository="owner/repo",
            created_at=datetime(2024, 1, 1),
            updated_at=datetime(2024, 1, 1),
            source_fingerprint="fp1",
            source_location_key="test.py:10:E501"
        )
        
        state = RepoState(
            repo_full_name="owner/repo",
            known_issues={"fp1": gh_issue},
            last_scan=datetime(2024, 1, 1),
            last_commit_sha="abc123"
        )
        
        data = state.to_dict()
        restored = RepoState.from_dict(data)
        
        assert restored.repo_full_name == state.repo_full_name
        assert restored.last_commit_sha == state.last_commit_sha
        assert "fp1" in restored.known_issues
        assert restored.known_issues["fp1"].number == 123


class TestBugHuntState:
    def test_save_load_roundtrip(self, tmp_path):
        gh_issue = GitHubIssue(
            number=123,
            title="Test",
            body="Body",
            labels=["bug"],
            state=IssueStatus.OPEN,
            url="https://github.com/owner/repo/issues/123",
            repository="owner/repo",
            created_at=datetime(2024, 1, 1),
            updated_at=datetime(2024, 1, 1),
            source_fingerprint="fp1",
            source_location_key="test.py:10:E501"
        )
        
        state = BugHuntState()
        state.repos["owner/repo"] = RepoState(
            repo_full_name="owner/repo",
            known_issues={"fp1": gh_issue},
            last_scan=datetime(2024, 1, 1),
        )
        
        state_file = tmp_path / "state.json"
        state.save(state_file)
        loaded = BugHuntState.load(state_file)
        
        assert loaded.version == state.version
        assert "owner/repo" in loaded.repos
        assert "fp1" in loaded.repos["owner/repo"].known_issues
    
    def test_load_nonexistent(self, tmp_path):
        state_file = tmp_path / "nonexistent.json"
        loaded = BugHuntState.load(state_file)
        assert loaded.version == 1
        assert loaded.repos == {}


if __name__ == "__main__":
    pytest.main([__file__, "-v"])