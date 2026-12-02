"""Tests for bug_hunter/main.py - list-based repos with CodeIssue persistence."""
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from bug_hunter.main import BugHunter
from bug_hunter.config import BugHunterConfig, RepoConfig
from bug_hunter.models import (
    BugHuntState,
    CodeIssue,
    GitHubIssue,
    GitHubPR,
    IssueStatus,
    PRStatus,
    RepoState,
    Severity,
)


@pytest.fixture
def mock_github_client():
    """Create a mock GitHub client."""
    with patch("bug_hunter.main.GitHubClient") as mock:
        client = AsyncMock()
        mock.return_value.__aenter__.return_value = client
        yield client


@pytest.fixture
def sample_state():
    """Create a sample BugHuntState with one repo and issues."""
    state = BugHuntState()
    repo = state.get_or_create_repo("owner/test-repo")
    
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
    
    github_issue = GitHubIssue(
        number=5,
        title="Hardcoded password",
        body="Found by semgrep",
        labels=["bug", "semgrep", "high"],
        url="https://github.com/owner/test-repo/issues/5",
        repository="owner/test-repo",
        source_fingerprint=issue.fingerprint,
        source_location_key=issue.location_key,
        state=IssueStatus.OPEN,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    repo.github_issues.append(github_issue)
    
    return state


@pytest.fixture
def temp_state_file(tmp_path):
    """Create a temporary state file path (empty)."""
    return tmp_path / ".bug_hunt_state.json"


@pytest.fixture
def temp_state_file_with_data(tmp_path, sample_state):
    """Create a temporary state file with sample data."""
    state_file = tmp_path / ".bug_hunt_state.json"
    sample_state.save(state_file)
    return state_file


@pytest.fixture
def base_config(temp_state_file):
    """Create a base BugHunterConfig for testing."""
    return BugHunterConfig(
        github_token="test-token",
        repos=[RepoConfig(owner="owner", name="test-repo")],
        dry_run=True,
        state_file=str(temp_state_file),
        dashboard_enabled=False,
        reports_dir=str(temp_state_file.parent / "reports"),
        log_level="DEBUG",
    )


class TestBugHunterInitialization:
    """Tests for BugHunter initialization."""
    
    def test_init_with_defaults(self, base_config):
        """Test initialization with default parameters."""
        hunter = BugHunter(base_config)
        assert hunter.config == base_config
        assert hunter.state is not None
        assert hunter.github is not None
    
    def test_init_with_custom_params(self, temp_state_file):
        """Test initialization with custom parameters."""
        config = BugHunterConfig(
            github_token="test-token",
            repos=[RepoConfig(owner="owner", name="test-repo")],
            auto_fix_enabled=True,
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        assert hunter.config.auto_fix_enabled is True
        assert hunter.config.dry_run is True
        assert hunter.config.github_token == "test-token"


class TestBugHunterRun:
    """Tests for the main run method."""
    
    @pytest.mark.asyncio
    async def test_run_single_repo(self, mock_github_client, base_config, temp_state_file):
        """Test run with single repository."""
        mock_github_client.run_semgrep.return_value = [
            {
                "file_path": "src/main.py",
                "line_number": 42,
                "column": 10,
                "rule_id": "PY-SEC-001",
                "message": "Hardcoded password",
                "severity": "HIGH",
                "tool": "semgrep",
            }
        ]
        mock_github_client.get_repo_issues.return_value = []
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[RepoConfig(owner="owner", name="test-repo")],
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        result = await hunter.run()
        
        assert result.repos_scanned == 1
        assert len(hunter.state.repos) == 1
        assert hunter.state.repos[0].repo_full_name == "owner/test-repo"
    
    @pytest.mark.asyncio
    async def test_run_multiple_repos(self, mock_github_client, temp_state_file):
        """Test run with multiple repositories."""
        mock_github_client.run_semgrep.return_value = []
        mock_github_client.get_repo_issues.return_value = []
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[
                RepoConfig(owner="owner", name="repo1"),
                RepoConfig(owner="owner", name="repo2"),
                RepoConfig(owner="owner", name="repo3"),
            ],
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        result = await hunter.run()
        
        assert result.repos_scanned == 3
        assert len(hunter.state.repos) == 3
        repo_names = {r.repo_full_name for r in hunter.state.repos}
        assert repo_names == {"owner/repo1", "owner/repo2", "owner/repo3"}
    
    @pytest.mark.asyncio
    async def test_run_saves_state(self, mock_github_client, temp_state_file):
        """Test that run saves state to file."""
        mock_github_client.run_semgrep.return_value = [
            {
                "file_path": "src/main.py",
                "line_number": 42,
                "column": 10,
                "rule_id": "PY-SEC-001",
                "message": "Hardcoded password",
                "severity": "HIGH",
                "tool": "semgrep",
            }
        ]
        mock_github_client.get_repo_issues.return_value = []
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[RepoConfig(owner="owner", name="test-repo")],
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        result = await hunter.run()
        
        # Verify state was saved
        assert temp_state_file.exists()
        with open(temp_state_file) as f:
            data = json.load(f)
        assert len(data["repos"]) == 1
        assert data["repos"][0]["repo_full_name"] == "owner/test-repo"
        assert data["version"] == 1


class TestBugHunterStatePersistence:
    """Tests for state persistence across runs."""
    
    @pytest.mark.asyncio
    async def test_state_persists_across_runs(self, mock_github_client, temp_state_file):
        """Test that state persists across multiple runs."""
        mock_github_client.run_semgrep.return_value = [
            {
                "file_path": "src/main.py",
                "line_number": 42,
                "column": 10,
                "rule_id": "PY-SEC-001",
                "message": "Hardcoded password",
                "severity": "HIGH",
                "tool": "semgrep",
            }
        ]
        mock_github_client.get_repo_issues.return_value = []
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[RepoConfig(owner="owner", name="test-repo")],
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        
        # First run
        hunter1 = BugHunter(config)
        await hunter1.run()
        
        # Second run - load existing state
        hunter2 = BugHunter(config)
        await hunter2.run()
        
        # Should not create duplicate issues
        assert len(hunter2.state.repos[0].issues) == 1
    
    @pytest.mark.asyncio
    async def test_last_scan_timestamp_updated(self, mock_github_client, temp_state_file):
        """Test that last_scan timestamp is updated on each run."""
        mock_github_client.run_semgrep.return_value = []
        mock_github_client.get_repo_issues.return_value = []
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[RepoConfig(owner="owner", name="test-repo")],
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        await hunter.run()
        
        assert hunter.state.repos[0].last_scan is not None
        
        # Second run should update timestamp
        first_scan = hunter.state.repos[0].last_scan
        await hunter.run()
        second_scan = hunter.state.repos[0].last_scan
        
        assert second_scan >= first_scan


class TestBugHunterAutoFix:
    """Tests for auto-fix functionality."""
    
    @pytest.mark.asyncio
    async def test_auto_fix_creates_pr(self, mock_github_client, temp_state_file):
        """Test that auto-fix creates a PR."""
        mock_github_client.run_semgrep.return_value = [
            {
                "file_path": "src/main.py",
                "line_number": 42,
                "column": 10,
                "rule_id": "PY-SEC-001",
                "message": "Hardcoded password",
                "severity": "HIGH",
                "tool": "semgrep",
            }
        ]
        mock_github_client.get_repo_issues.return_value = []
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        mock_github_client.create_fix_pr.return_value = GitHubPR(
            number=10,
            title="Fix: Hardcoded password",
            body="Auto-fix for issue",
            labels=["fix", "semgrep"],
            url="https://github.com/owner/test-repo/pull/10",
            repository="owner/test-repo",
            source_fingerprints=["abc123"],
            files_changed=["src/main.py"],
        )
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[RepoConfig(owner="owner", name="test-repo")],
            auto_fix_enabled=True,
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        await hunter.run()
        
        # Verify PR was created in state
        assert len(hunter.state.repos[0].open_prs) == 1
        assert hunter.state.repos[0].open_prs[0].number == 10


class TestBugHunterPRHandling:
    """Tests for PR handling."""
    
    @pytest.mark.asyncio
    async def test_process_open_prs(self, mock_github_client, temp_state_file):
        """Test processing open PRs."""
        mock_github_client.get_open_prs.return_value = [
            GitHubPR(
                number=10,
                title="Fix: Hardcoded password",
                body="Auto-fix for issue",
                labels=["fix", "semgrep"],
                url="https://github.com/owner/test-repo/pull/10",
                repository="owner/test-repo",
                source_fingerprints=["abc123"],
                files_changed=["src/main.py"],
            )
        ]
        mock_github_client.run_semgrep.return_value = []
        mock_github_client.get_repo_issues.return_value = []
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[RepoConfig(owner="owner", name="test-repo")],
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        await hunter.run()
        
        assert len(hunter.state.repos[0].open_prs) == 1
        assert hunter.state.repos[0].open_prs[0].number == 10
    
    @pytest.mark.asyncio
    async def test_pr_closed_removes_from_state(self, mock_github_client, temp_state_file):
        """Test that closed PRs are removed from state."""
        # Create state with a PR
        state = BugHuntState()
        repo = state.get_or_create_repo("owner/test-repo")
        pr = GitHubPR(
            number=10,
            title="Fix",
            body="Body",
            labels=["fix"],
            url="https://github.com/owner/test-repo/pull/10",
            repository="owner/test-repo",
            source_fingerprints=["abc123"],
            files_changed=["src/main.py"],
        )
        repo.open_prs.append(pr)
        state.save(temp_state_file)
        
        # Mock GitHub returning no open PRs (PR was closed/merged)
        mock_github_client.get_open_prs.return_value = []
        mock_github_client.run_semgrep.return_value = []
        mock_github_client.get_repo_issues.return_value = []
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[RepoConfig(owner="owner", name="test-repo")],
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        await hunter.run()
        
        # PR should be removed from state
        assert len(hunter.state.repos[0].open_prs) == 0


class TestBugHunterErrorHandling:
    """Tests for error handling."""
    
    @pytest.mark.asyncio
    async def test_semgrep_failure_continues(self, mock_github_client, temp_state_file):
        """Test that semgrep failure doesn't stop processing other repos."""
        mock_github_client.run_semgrep.side_effect = [
            Exception("Semgrep failed"),
            [],  # Second repo succeeds
        ]
        mock_github_client.get_repo_issues.return_value = []
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[
                RepoConfig(owner="owner", name="repo1"),
                RepoConfig(owner="owner", name="repo2"),
            ],
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        await hunter.run()
        
        # Should still process repo2
        assert len(hunter.state.repos) == 2
        assert hunter.state.repos[1].repo_full_name == "owner/repo2"
    
    @pytest.mark.asyncio
    async def test_github_api_failure_handled(self, mock_github_client, temp_state_file):
        """Test that GitHub API failures are handled gracefully."""
        mock_github_client.run_semgrep.return_value = [
            {
                "file_path": "src/main.py",
                "line_number": 42,
                "column": 10,
                "rule_id": "PY-SEC-001",
                "message": "Hardcoded password",
                "severity": "HIGH",
                "tool": "semgrep",
            }
        ]
        mock_github_client.get_repo_issues.side_effect = Exception("API rate limited")
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[RepoConfig(owner="owner", name="test-repo")],
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        # Should not raise
        await hunter.run()
        
        # Issue should still be in state
        assert len(hunter.state.repos[0].issues) == 1


class TestBugHunterIntegration:
    """Integration-style tests."""
    
    @pytest.mark.asyncio
    async def test_full_workflow_new_issue_to_fixed(self, mock_github_client, temp_state_file):
        """Test full workflow: new issue -> GitHub issue created -> fixed -> closed."""
        # Run 1: New issue found
        mock_github_client.run_semgrep.return_value = [
            {
                "file_path": "src/main.py",
                "line_number": 42,
                "column": 10,
                "rule_id": "PY-SEC-001",
                "message": "Hardcoded password",
                "severity": "HIGH",
                "tool": "semgrep",
            }
        ]
        mock_github_client.get_repo_issues.return_value = []
        mock_github_client.get_accessible_repos.return_value = []
        
        mock_repo = MagicMock()
        mock_github_client.get_repo.return_value = mock_repo
        mock_github_client.create_issue.return_value = GitHubIssue(
            number=5,
            title="Hardcoded password",
            body="Found by semgrep",
            labels=["bug", "semgrep", "high"],
            url="https://github.com/owner/test-repo/issues/5",
            repository="owner/test-repo",
            source_fingerprint="abc123",
            source_location_key="src/main.py:42:PY-SEC-001",
            state=IssueStatus.OPEN,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        
        config = BugHunterConfig(
            github_token="test-token",
            repos=[RepoConfig(owner="owner", name="test-repo")],
            dry_run=True,
            state_file=str(temp_state_file),
            dashboard_enabled=False,
            reports_dir=str(temp_state_file.parent / "reports"),
        )
        hunter = BugHunter(config)
        await hunter.run()
        
        assert len(hunter.state.repos[0].issues) == 1
        assert len(hunter.state.repos[0].github_issues) == 1
        
        # Run 2: Issue fixed (semgrep returns empty)
        mock_github_client.run_semgrep.return_value = []
        mock_github_client.get_repo_issues.return_value = [
            GitHubIssue(
                number=5,
                title="Hardcoded password",
                body="Found by semgrep",
                labels=["bug", "semgrep", "high"],
                url="https://github.com/owner/test-repo/issues/5",
                repository="owner/test-repo",
                source_fingerprint="abc123",
                source_location_key="src/main.py:42:PY-SEC-001",
                state=IssueStatus.OPEN,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
        ]
        mock_github_client.close_issue.return_value = True
        
        hunter2 = BugHunter(config)
        await hunter2.run()
        
        assert hunter2.state.repos[0].github_issues[0].state == IssueStatus.CLOSED


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
