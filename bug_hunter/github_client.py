"""
GitHub API client wrapper.
"""
import asyncio
from dataclasses import dataclass
from typing import Optional
from github import Github, GithubException
from github.Repository import Repository
from github.Issue import Issue as GHIssue
from github.Label import Label

from bug_hunter.models import CodeIssue, GitHubIssue, IssueStatus, Severity
from bug_hunter.config import RepoConfig
import logging

logger = logging.getLogger(__name__)


@dataclass
class IssueCreationResult:
    success: bool
    issue: Optional[GitHubIssue] = None
    error: Optional[str] = None
    is_duplicate: bool = False


class GitHubClient:
    """Wrapper around PyGithub for bug hunter operations."""
    
    def __init__(self, token: str):
        self.github = Github(token)
        self._user = None
    
    @property
    def user(self):
        if self._user is None:
            self._user = self.github.get_user()
        return self._user
    
    def get_repo(self, owner: str, name: str) -> Repository:
        """Get repository by owner/name."""
        return self.github.get_repo(f"{owner}/{name}")
    
    def get_accessible_repos(self) -> list[Repository]:
        """Get all repositories accessible to the token."""
        return list(self.user.get_repos(type="all", sort="updated"))
    
    def ensure_labels(self, repo: Repository, labels: list[str]) -> dict[str, Label]:
        """Ensure labels exist on repo, create if missing. Returns label name -> Label map."""
        existing = {label.name: label for label in repo.get_labels()}
        result = {}
        
        for label_name in labels:
            if label_name in existing:
                result[label_name] = existing[label_name]
            else:
                try:
                    # Create label with default color based on name
                    color = self._label_color(label_name)
                    label = repo.create_label(name=label_name, color=color, description=f"Automated: {label_name}")
                    result[label_name] = label
                    logger.info(f"Created label '{label_name}' on {repo.full_name}")
                except GithubException as e:
                    if e.status == 422:  # Already exists (race condition)
                        label = repo.get_label(label_name)
                        result[label_name] = label
                    else:
                        raise
        return result
    
    def _label_color(self, name: str) -> str:
        """Get color for label based on name."""
        colors = {
            "bug": "d73a4a",
            "security": "b60205",
            "performance": "fbca04",
            "style": "0075ca",
            "documentation": "0075ca",
            "automated": "6f42c1",
            "critical": "b60205",
            "high": "d73a4a",
            "medium": "fbca04",
            "low": "0e8a16",
            "fixed": "28a745",
            "duplicate": "cfd3d7",
        }
        return colors.get(name.lower(), "6f42c1")
    
    def search_existing_issues(
        self, 
        repo: Repository, 
        fingerprint: str, 
        location_key: str
    ) -> Optional[GHIssue]:
        """Search for existing issue by fingerprint or location key."""
        # Search by fingerprint in body
        try:
            issues = repo.get_issues(state="all", labels=["automated"])
            for issue in issues:
                if fingerprint in issue.body or location_key in issue.body:
                    return issue
        except GithubException:
            pass
        return None
    
    def create_issue(
        self, 
        repo: Repository, 
        code_issue: CodeIssue, 
        config: RepoConfig,
        labels_map: dict[str, Label]
    ) -> IssueCreationResult:
        """Create a GitHub issue from a code issue."""
        # Check for duplicate
        existing = self.search_existing_issues(repo, code_issue.fingerprint, code_issue.location_key)
        if existing:
            return IssueCreationResult(
                success=False,
                is_duplicate=True,
                error=f"Duplicate of issue #{existing.number}"
            )
        
        # Build issue title and body
        severity_emoji = {
            Severity.CRITICAL: "🔴",
            Severity.HIGH: "🟠", 
            Severity.MEDIUM: "🟡",
            Severity.LOW: "🟢",
        }
        emoji = severity_emoji.get(code_issue.severity, "⚪")
        
        title = f"[{code_issue.tool}] {code_issue.rule_id}: {code_issue.message[:80]}"
        if len(title) > 100:
            title = title[:97] + "..."
        
        body = f"""{emoji} **Automated Bug Detection**

**Tool:** `{code_issue.tool}`
**Rule:** `{code_issue.rule_id}`
**Severity:** {code_issue.severity.value.upper()}
**File:** `{code_issue.file_path}:{code_issue.line_number}:{code_issue.column}`

**Message:**
{code_issue.message}

**Code Context:**
``` 
{code_issue.code_snippet or "N/A"}
```

**Suggested Fix:**
{code_issue.suggested_fix or "_No automatic fix suggestion available_"}

**Confidence:** {code_issue.confidence:.0%}

---
*Fingerprint:* `{code_issue.fingerprint}`
*Location Key:* `{code_issue.location_key}`
*This issue was created automatically. It will be closed automatically when the underlying code issue is fixed.*
"""
        
        # Prepare labels
        issue_labels = config.labels + [code_issue.severity.value, code_issue.tool]
        label_objects = [labels_map[l] for l in issue_labels if l in labels_map]
        
        try:
            if not config.enabled:
                return IssueCreationResult(success=False, error="Repo scanning disabled")
            
            gh_issue = repo.create_issue(
                title=title,
                body=body,
                labels=label_objects
            )
            
            issue = GitHubIssue(
                number=gh_issue.number,
                title=gh_issue.title,
                body=gh_issue.body,
                labels=[l.name for l in gh_issue.labels],
                state=IssueStatus.OPEN,
                url=gh_issue.html_url,
                repository=repo.full_name,
                created_at=gh_issue.created_at,
                updated_at=gh_issue.updated_at,
                source_fingerprint=code_issue.fingerprint,
                source_location_key=code_issue.location_key,
            )
            
            return IssueCreationResult(success=True, issue=issue)
            
        except GithubException as e:
            return IssueCreationResult(success=False, error=str(e))
    
    def close_issue(self, repo: Repository, issue_number: int, reason: str = "Fixed") -> bool:
        """Close a GitHub issue."""
        try:
            issue = repo.get_issue(number=issue_number)
            if issue.state == "open":
                issue.edit(state="closed")
                logger.info(f"Closed issue #{issue_number} on {repo.full_name}: {reason}")
                return True
            return False
        except GithubException as e:
            logger.error(f"Failed to close issue #{issue_number} on {repo.full_name}: {e}")
            return False
    
    def update_issue(self, repo: Repository, issue_number: int, body: str) -> bool:
        """Update issue body."""
        try:
            issue = repo.get_issue(number=issue_number)
            issue.edit(body=body)
            return True
        except GithubException as e:
            logger.error(f"Failed to update issue #{issue_number} on {repo.full_name}: {e}")
            return False
    
    def get_repo_default_branch(self, repo: Repository) -> str:
        """Get default branch name."""
        return repo.default_branch
    
    def get_file_content(self, repo: Repository, path: str, ref: str) -> Optional[str]:
        """Get file content at specific ref."""
        try:
            content = repo.get_contents(path, ref=ref)
            if hasattr(content, 'decoded_content'):
                return content.decoded_content.decode('utf-8')
            return None
        except GithubException:
            return None
    
    def get_latest_commit_sha(self, repo: Repository, branch: str = None) -> Optional[str]:
        """Get latest commit SHA for a branch."""
        try:
            if branch is None:
                branch = repo.default_branch
            commits = repo.get_commits(sha=branch)
            return commits[0].sha if commits.totalCount > 0 else None
        except GithubException:
            return None


async def create_github_client(token: str) -> GitHubClient:
    """Create GitHub client (async wrapper for consistency)."""
    return GitHubClient(token)