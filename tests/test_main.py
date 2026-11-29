"""
Tests for bug hunter main orchestration.
"""
import pytest
from unittest.mock import MagicMock, patch, AsyncMock
from pathlib import Path
from datetime import datetime

from bug_hunter.main import BugHunter, HuntResult
from bug_hunter.config import BugHunterConfig, RepoConfig
from bug_hunter.models import BugHuntState, RepoState, GitHubIssue, IssueStatus, CodeIssue, Severity


class TestBugHunter:
    @pytest.fixture
    def config(self):
        return BugHunterConfig(
            github_token="test_token",
            repos=[RepoConfig(owner="owner", name="repo")],
            dry_run=True,
            state_file=".test_state.json"
        )
    
    @pytest.fixture
    def hunter(self, config):
        return BugHunter(config)
    
    @pytest.mark.asyncio
    async def test_run_dry_run(self, hunter):
        with patch.object(hunter.github, 'get_accessible_repos', return_value=[]):
            with patch.object(hunter.repo_manager, 'clone_or_update') as mock_clone:
                mock_clone.return_value = Path("/tmp/test_repo")
                with patch.object(hunter.repo_manager, 'get_current_commit_sha', return_value="abc123"):
                    with patch.object(hunter.repo_manager, 'scan_repository', return_value=[]):
                        result = await hunter.run()
        
        assert isinstance(result, HuntResult)
        assert result.repos_scanned >= 0
    
    @pytest.mark.asyncio
    async def test_scan_repository_new_issues(self, hunter):
        repo_config = RepoConfig(owner="owner", name="repo")
        
        # Mock repo state
        hunter.state.repos["owner/repo"] = RepoState(repo_full_name="owner/repo")
        
        # Mock clone
        with patch.object(hunter.repo_manager, 'clone_or_update', return_value=Path("/tmp/repo")):
            with patch.object(hunter.repo_manager, 'get_current_commit_sha', return_value="new_sha"):
                with patch.object(hunter.repo_manager, 'scan_repository') as mock_scan:
                    mock_scan.return_value = [
                        CodeIssue(
                            file_path="test.py", line_number=10, column=5,
                            rule_id="E501", message="Line too long",
                            severity=Severity.MEDIUM, tool="ruff"
                        )
                    ]
                    with patch.object(hunter.github, 'get_repo') as mock_get_repo:
                        mock_gh_repo = MagicMock()
                        mock_get_repo.return_value = mock_gh_repo
                        with patch.object(hunter.github, 'ensure_labels', return_value={}):
                            with patch.object(hunter.github, 'create_issue') as mock_create:
                                mock_create.return_value = MagicMock(
                                    success=True,
                                    issue=GitHubIssue(
                                        number=1, title="Test", body="Body", labels=["bug"],
                                        url="https://github.com/owner/repo/issues/1",
                                        repository="owner/repo",
                                        created_at=datetime.now(),
                                        updated_at=datetime.now(),
                                        source_fingerprint="fp1",
                                        source_location_key="test.py:10:E501"
                                    ),
                                    is_duplicate=False
                                )
                                result = await hunter._scan_repository(repo_config)
        
        assert result["issues_created"] == 1
        assert result["scanned_issues"] == 1
    
    @pytest.mark.asyncio
    async def test_scan_repository_auto_close(self, hunter):
        repo_config = RepoConfig(owner="owner", name="repo", auto_close_fixed=True)
        
        # Existing issue in state that won't be found in current scan
        existing_issue = GitHubIssue(
            number=5,
            title="Old Issue",
            body="Old body",
            labels=["bug"],
            state=IssueStatus.OPEN,
            url="https://github.com/owner/repo/issues/5",
            repository="owner/repo",
            created_at=datetime(2024, 1, 1),
            updated_at=datetime(2024, 1, 1),
            source_fingerprint="old_fp",
            source_location_key="old.py:5:OLD"
        )
        hunter.state.repos["owner/repo"] = RepoState(
            repo_full_name="owner/repo",
            known_issues={"old_fp": existing_issue}
        )
        
        with patch.object(hunter.repo_manager, 'clone_or_update', return_value=Path("/tmp/repo")):
            with patch.object(hunter.repo_manager, 'get_current_commit_sha', return_value="new_sha"):
                with patch.object(hunter.repo_manager, 'scan_repository', return_value=[]):  # No issues found
                    with patch.object(hunter.github, 'get_repo') as mock_get_repo:
                        mock_gh_repo = MagicMock()
                        mock_get_repo.return_value = mock_gh_repo
                        with patch.object(hunter.github, 'ensure_labels', return_value={}):
                            with patch.object(hunter.github, 'close_issue', return_value=True):
                                result = await hunter._scan_repository(repo_config)
        
        assert result["issues_closed"] == 1
        assert hunter.state.repos["owner/repo"].known_issues["old_fp"].state == IssueStatus.FIXED
    
    @pytest.mark.asyncio
    async def test_scan_repository_skip_unchanged(self, hunter):
        repo_config = RepoConfig(owner="owner", name="repo")
        hunter.state.repos["owner/repo"] = RepoState(
            repo_full_name="owner/repo",
            last_commit_sha="same_sha",
            last_scan=datetime.now()
        )
        
        with patch.object(hunter.repo_manager, 'clone_or_update', return_value=Path("/tmp/repo")):
            with patch.object(hunter.repo_manager, 'get_current_commit_sha', return_value="same_sha"):
                result = await hunter._scan_repository(repo_config)
        
        assert result["scanned_issues"] == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])