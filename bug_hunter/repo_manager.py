"""
Repository manager for cloning and scanning.
"""
import tempfile
import shutil
from pathlib import Path
from typing import Optional
from git import Repo as GitRepo, GitCommandError
import logging

from bug_hunter.config import RepoConfig
from bug_hunter.scanners import CompositeScanner, ScanResult
from bug_hunter.models import CodeIssue

logger = logging.getLogger(__name__)


class RepositoryManager:
    """Manages repository cloning and scanning."""
    
    def __init__(self, base_dir: Optional[Path] = None):
        self.base_dir = base_dir or Path(tempfile.gettempdir()) / "bug_hunt_repos"
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.scanner = CompositeScanner()
    
    def clone_or_update(self, repo_config: RepoConfig, github_token: str) -> Path:
        """Clone repository or update existing clone."""
        repo_dir = self.base_dir / repo_config.owner / repo_config.name
        repo_url = f"https://{github_token}@github.com/{repo_config.owner}/{repo_config.name}.git"
        
        if repo_dir.exists():
            try:
                repo = GitRepo(repo_dir)
                origin = repo.remotes.origin
                origin.set_url(repo_url)
                origin.fetch()
                repo.git.reset("--hard", "origin/HEAD")
                logger.info(f"Updated existing repo: {repo_config.full_name}")
            except GitCommandError as e:
                logger.warning(f"Failed to update {repo_config.full_name}, re-cloning: {e}")
                shutil.rmtree(repo_dir, ignore_errors=True)
                return self._clone_new(repo_url, repo_dir)
        else:
            return self._clone_new(repo_url, repo_dir)
        
        return repo_dir
    
    def _clone_new(self, repo_url: str, repo_dir: Path) -> Path:
        """Clone a new repository."""
        repo_dir.parent.mkdir(parents=True, exist_ok=True)
        GitRepo.clone_from(repo_url, repo_dir, depth=1)
        logger.info(f"Cloned new repo: {repo_dir}")
        return repo_dir
    
    def scan_repository(self, repo_path: Path, repo_config: RepoConfig) -> list[CodeIssue]:
        """Scan a repository for issues."""
        patterns = repo_config.scan_patterns
        exclude_patterns = repo_config.exclude_patterns
        
        # Run all scanners
        all_issues = self.scanner.get_all_issues(repo_path, patterns)
        
        # Filter by exclude patterns
        filtered_issues = []
        for issue in all_issues:
            if not self._matches_exclude(issue.file_path, exclude_patterns, repo_path):
                filtered_issues.append(issue)
        
        # Filter by severity threshold
        severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        threshold = severity_order.get(repo_config.severity_threshold.lower(), 1)
        final_issues = [
            issue for issue in filtered_issues
            if severity_order.get(issue.severity.value.lower(), 1) >= threshold
        ]
        
        # Limit issues per repo
        if len(final_issues) > repo_config.max_issues_per_run:
            # Sort by severity (highest first) then by file
            severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            final_issues.sort(
                key=lambda i: (-severity_rank.get(i.severity.value, 0), i.file_path, i.line_number)
            )
            final_issues = final_issues[:repo_config.max_issues_per_run]
        
        logger.info(f"Scanned {repo_config.full_name}: {len(final_issues)} issues after filtering")
        return final_issues
    
    def _matches_exclude(self, file_path: str, exclude_patterns: list[str], repo_path: Path) -> bool:
        """Check if file matches any exclude pattern."""
        try:
            rel_path = Path(file_path).relative_to(repo_path)
        except ValueError:
            rel_path = Path(file_path)
        
        rel_str = str(rel_path)
        for pattern in exclude_patterns:
            if self._match_pattern(rel_str, pattern):
                return True
        return False
    
    def _match_pattern(self, path: str, pattern: str) -> bool:
        """Simple glob pattern matching."""
        import fnmatch
        return fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(path, f"*/{pattern}")
    
    def get_current_commit_sha(self, repo_path: Path) -> Optional[str]:
        """Get current commit SHA."""
        try:
            repo = GitRepo(repo_path)
            return repo.head.commit.hexsha
        except Exception:
            return None
    
    def cleanup_old_repos(self, max_age_days: int = 7):
        """Clean up old repository clones."""
        import time
        now = time.time()
        for owner_dir in self.base_dir.iterdir():
            if owner_dir.is_dir():
                for repo_dir in owner_dir.iterdir():
                    if repo_dir.is_dir():
                        mtime = repo_dir.stat().st_mtime
                        if (now - mtime) > (max_age_days * 86400):
                            shutil.rmtree(repo_dir, ignore_errors=True)
                            logger.info(f"Cleaned up old repo: {repo_dir}")