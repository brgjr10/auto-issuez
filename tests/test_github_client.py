"""
Tests for GitHub client.
"""
import pytest
from unittest.mock import MagicMock, patch, PropertyMock
from github import GithubException

from bug_hunter.github_client import GitHubClient, IssueCreationResult
from bug_hunter.models import CodeIssue, Severity
from bug_hunter.config import RepoConfig


class TestGitHubClient:
    @pytest.fixture
    def client(self):
        return GitHubClient("test_token")
    
    @pytest.fixture
    def mock_repo(self):
        repo = MagicMock()
        repo.full_name = "owner/repo"
        repo.default_branch = "main"
        return repo
    
    @pytest.fixture
    def mock_issue(self):
        issue = MagicMock()
        issue.number = 123
        issue.title = "Test Issue"
        issue.body = "Test body"
        issue.labels = [MagicMock(name="bug"), MagicMock(name="automated")]
        issue.state = "open"
        issue.html_url = "https://github.com/owner/repo/issues/123"
        issue.created_at = "2024-01-01T12:00:00Z"
        issue.updated_at = "2024-01-01T12:00:00Z"
        return issue
    
    @pytest.fixture
    def sample_code_issue(self):
        return CodeIssue(
            file_path="test.py",
            line_number=10,
            column=5,
            rule_id="E501",
            message="Line too long",
            severity=Severity.MEDIUM,
            tool="ruff",
            code_snippet="very_long_line()",
            suggested_fix="Break line",
            confidence=0.9
        )
    
    @pytest.fixture
    def repo_config(self):
        return RepoConfig(owner="owner", name="repo", labels=["bug", "automated"])
    
    def test_label_color_mapping(self, client):
        assert client._label_color("bug") == "d73a4a"
        assert client._label_color("critical") == "b60205"
        assert client._label_color("high") == "d73a4a"
        assert client._label_color("medium") == "fbca04"
        assert client._label_color("low") == "0e8a16"
        assert client._label_color("unknown") == "6f42c1"
    
    def test_create_issue_success(self, client, mock_repo, mock_issue, sample_code_issue, repo_config):
        mock_repo.create_issue.return_value = mock_issue
        
        labels_map = {
            "bug": MagicMock(name="bug"),
            "automated": MagicMock(name="automated"),
            "medium": MagicMock(name="medium"),
            "ruff": MagicMock(name="ruff"),
        }
        
        with patch.object(client, 'search_existing_issues', return_value=None):
            result = client.create_issue(mock_repo, sample_code_issue, repo_config, labels_map)
        
        assert result.success is True
        assert result.issue is not None
        assert result.issue.number == 123
        assert result.issue.source_fingerprint == sample_code_issue.fingerprint
        assert result.issue.source_location_key == sample_code_issue.location_key
    
    def test_create_issue_duplicate(self, client, mock_repo, sample_code_issue, repo_config, mock_issue):
        labels_map = {"bug": MagicMock(), "automated": MagicMock(), "medium": MagicMock(), "ruff": MagicMock()}
        
        with patch.object(client, 'search_existing_issues', return_value=mock_issue):
            result = client.create_issue(mock_repo, sample_code_issue, repo_config, labels_map)
        
        assert result.success is False
        assert result.is_duplicate is True
    
    def test_create_issue_disabled_repo(self, client, mock_repo, sample_code_issue, repo_config):
        repo_config.enabled = False
        labels_map = {"bug": MagicMock()}
        
        result = client.create_issue(mock_repo, sample_code_issue, repo_config, labels_map)
        
        assert result.success is False
        assert "disabled" in result.error
    
    def test_close_issue_success(self, client, mock_repo):
        mock_issue = MagicMock()
        mock_issue.state = "open"
        mock_repo.get_issue.return_value = mock_issue
        
        result = client.close_issue(mock_repo, 123, "Fixed")
        
        assert result is True
        mock_issue.edit.assert_called_once_with(state="closed")
    
    def test_close_issue_already_closed(self, client, mock_repo):
        mock_issue = MagicMock()
        mock_issue.state = "closed"
        mock_repo.get_issue.return_value = mock_issue
        
        result = client.close_issue(mock_repo, 123, "Fixed")
        
        assert result is False
    
    def test_search_existing_issues(self, client, mock_repo):
        issue1 = MagicMock()
        issue1.body = "fingerprint: abc123\nlocation: test.py:10:E501"
        issue1.number = 1
        
        issue2 = MagicMock()
        issue2.body = "other content"
        issue2.number = 2
        
        mock_repo.get_issues.return_value = [issue1, issue2]
        
        result = client.search_existing_issues(mock_repo, "abc123", "test.py:10:E501")
        
        assert result == issue1
    
    def test_search_existing_issues_not_found(self, client, mock_repo):
        issue = MagicMock()
        issue.body = "no match here"
        mock_repo.get_issues.return_value = [issue]
        
        result = client.search_existing_issues(mock_repo, "abc123", "test.py:10:E501")
        
        assert result is None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])