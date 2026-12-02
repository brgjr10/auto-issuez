"""
Data models for bug hunter.
"""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional
import hashlib
import json


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IssueStatus(str, Enum):
    OPEN = "open"
    CLOSED = "closed"
    FIXED = "fixed"


class PRStatus(str, Enum):
    OPEN = "open"
    CLOSED = "closed"
    MERGED = "merged"


@dataclass
class CodeIssue:
    """Represents a detected code issue."""
    file_path: str
    line_number: int
    column: int
    rule_id: str
    message: str
    severity: Severity
    tool: str
    code_snippet: str = ""
    suggested_fix: Optional[str] = None
    confidence: float = 1.0
    
    def __post_init__(self):
        if isinstance(self.severity, str):
            self.severity = Severity(self.severity.lower())
    
    @property
    def fingerprint(self) -> str:
        """Unique fingerprint for deduplication."""
        content = f"{self.file_path}:{self.line_number}:{self.rule_id}:{self.message}"
        return hashlib.sha256(content.encode()).hexdigest()[:16]
    
    @property
    def location_key(self) -> str:
        """Key for tracking issue location across runs."""
        return f"{self.file_path}:{self.line_number}:{self.rule_id}"
    
    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "line_number": self.line_number,
            "column": self.column,
            "rule_id": self.rule_id,
            "message": self.message,
            "severity": self.severity.value,
            "tool": self.tool,
            "code_snippet": self.code_snippet,
            "suggested_fix": self.suggested_fix,
            "confidence": self.confidence,
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "CodeIssue":
        return cls(
            file_path=data["file_path"],
            line_number=data["line_number"],
            column=data["column"],
            rule_id=data["rule_id"],
            message=data["message"],
            severity=Severity(data["severity"]),
            tool=data["tool"],
            code_snippet=data.get("code_snippet", ""),
            suggested_fix=data.get("suggested_fix"),
            confidence=data.get("confidence", 1.0),
        )


@dataclass
class GitHubIssue:
    """Represents a GitHub issue created from a code issue."""
    number: int
    title: str
    body: str
    labels: list[str]
    state: IssueStatus = IssueStatus.OPEN
    url: str = ""
    repository: str = ""
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    source_fingerprint: str = ""
    source_location_key: str = ""
    source_issue: Optional[CodeIssue] = None
    
    def to_dict(self) -> dict:
        return {
            "number": self.number,
            "title": self.title,
            "body": self.body,
            "labels": self.labels,
            "state": self.state.value,
            "url": self.url,
            "repository": self.repository,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "source_fingerprint": self.source_fingerprint,
            "source_location_key": self.source_location_key,
            "source_issue": self.source_issue.to_dict() if self.source_issue else None,
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "GitHubIssue":
        source_issue = None
        if data.get("source_issue"):
            source_issue = CodeIssue.from_dict(data["source_issue"])
        return cls(
            number=data["number"],
            title=data["title"],
            body=data["body"],
            labels=data["labels"],
            state=IssueStatus(data["state"]),
            url=data["url"],
            repository=data["repository"],
            created_at=datetime.fromisoformat(data["created_at"]),
            updated_at=datetime.fromisoformat(data["updated_at"]),
            source_fingerprint=data.get("source_fingerprint", ""),
            source_location_key=data.get("source_location_key", ""),
            source_issue=source_issue,
        )


@dataclass
class RepoConfig:
    """Configuration for a repository."""
    owner: str
    name: str
    branches: list[str] = field(default_factory=lambda: ["main"])
    scanners: list[str] = field(default_factory=list)
    auto_fix: bool = False
    exclusions: list[str] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "owner": self.owner,
            "name": self.name,
            "branches": self.branches,
            "scanners": self.scanners,
            "auto_fix": self.auto_fix,
            "exclusions": self.exclusions,
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "RepoConfig":
        return cls(
            owner=data["owner"],
            name=data["name"],
            branches=data.get("branches", ["main"]),
            scanners=data.get("scanners", []),
            auto_fix=data.get("auto_fix", False),
            exclusions=data.get("exclusions", []),
        )


@dataclass
class RepoState:
    """Tracks state for a single repository."""
    path: str
    name: str
    issues: list[CodeIssue] = field(default_factory=list)
    open_prs: list[GitHubIssue] = field(default_factory=list)
    last_scan: Optional[datetime] = None
    config: Optional[RepoConfig] = None
    
    @property
    def repo_full_name(self) -> str:
        """Backward compatibility property."""
        return self.path
    
    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "name": self.name,
            "issues": [issue.to_dict() for issue in self.issues],
            "open_prs": [issue.to_dict() for issue in self.open_prs],
            "last_scan": self.last_scan.isoformat() if self.last_scan else None,
            "config": self.config.to_dict() if self.config else None,
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "RepoState":
        # Handle both old format (repo_full_name) and new format (path/name)
        if "path" in data:
            path = data["path"]
            name = data.get("name", path.split("/")[-1] if "/" in path else path)
        else:
            # Old format
            path = data.get("repo_full_name", "")
            name = path.split("/")[-1] if "/" in path else path
        
        state = cls(
            path=path,
            name=name,
            last_scan=datetime.fromisoformat(data["last_scan"]) if data.get("last_scan") else None,
            config=RepoConfig.from_dict(data["config"]) if data.get("config") else None,
        )
        state.issues = [CodeIssue.from_dict(i) for i in data.get("issues", [])]
        # open_prs now stores GitHubIssue (not GitHubPR)
        state.open_prs = [GitHubIssue.from_dict(pr) for pr in data.get("open_prs", [])]
        return state
    
    def get_issue_by_fingerprint(self, fingerprint: str) -> Optional[CodeIssue]:
        """Find a CodeIssue by its fingerprint."""
        for issue in self.issues:
            if issue.fingerprint == fingerprint:
                return issue
        return None
    
    def get_pr_by_fingerprints(self, fingerprints: list[str]) -> Optional[GitHubIssue]:
        """Find a PR/Issue that contains any of the given fingerprints."""
        for pr in self.open_prs:
            if pr.source_fingerprint in fingerprints:
                return pr
        return None


@dataclass
class BugHuntState:
    """Global state for bug hunter."""
    repos: list[RepoState] = field(default_factory=list)
    last_run: Optional[datetime] = None
    total_issues: int = 0
    fixed_issues: int = 0
    config_version: int = 1
    
    def to_dict(self) -> dict:
        return {
            "config_version": self.config_version,
            "last_run": self.last_run.isoformat() if self.last_run else None,
            "total_issues": self.total_issues,
            "fixed_issues": self.fixed_issues,
            "repos": [repo.to_dict() for repo in self.repos],
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "BugHuntState":
        # Handle both old format (version, repos as dict) and new format
        if "repos" in data and isinstance(data["repos"], list):
            # New format
            state = cls(
                config_version=data.get("config_version", 1),
                last_run=datetime.fromisoformat(data["last_run"]) if data.get("last_run") else None,
                total_issues=data.get("total_issues", 0),
                fixed_issues=data.get("fixed_issues", 0),
            )
            state.repos = [RepoState.from_dict(repo_data) for repo_data in data.get("repos", [])]
        else:
            # Old format - migrate
            state = cls(
                config_version=1,
                last_run=datetime.now(),
                total_issues=0,
                fixed_issues=0,
            )
            # Migrate old dict-based repos
            old_repos = data.get("repos", {})
            for repo_key, repo_data in old_repos.items():
                # Convert known_issues to issues list
                issues = []
                open_prs = []
                for issue_key, issue_data in repo_data.get("known_issues", {}).items():
                    # Create CodeIssue from the old known_issue data
                    # Extract file path from location_key
                    location_key = issue_data.get("source_location_key", "")
                    if ":" in location_key:
                        parts = location_key.split(":")
                        file_path = parts[0]
                        line_number = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 1
                        rule_id = ":".join(parts[2:]) if len(parts) > 2 else "unknown"
                    else:
                        file_path = "unknown"
                        line_number = 1
                        rule_id = "unknown"
                    
                    # Map severity string
                    severity_str = "medium"
                    for label in issue_data.get("labels", []):
                        if label in ["critical", "high", "medium", "low"]:
                            severity_str = label
                            break
                    
                    issue = CodeIssue(
                        file_path=file_path,
                        line_number=line_number,
                        column=1,
                        rule_id=rule_id,
                        message=issue_data.get("title", ""),
                        severity=Severity(severity_str),
                        tool="semgrep",  # default
                        code_snippet="",
                        suggested_fix=None,
                        confidence=1.0,
                    )
                    # Override fingerprint to match the old one
                    issue._fingerprint = issue_data.get("source_fingerprint", "")
                    issues.append(issue)
                    
                    # Create GitHubIssue from old data
                    github_issue = GitHubIssue(
                        number=issue_data.get("number", 0),
                        title=issue_data.get("title", ""),
                        body=issue_data.get("body", ""),
                        labels=issue_data.get("labels", []),
                        state=IssueStatus(issue_data.get("state", "open")),
                        url=issue_data.get("url", ""),
                        repository=issue_data.get("repository", ""),
                        created_at=datetime.fromisoformat(issue_data.get("created_at", datetime.now().isoformat())),
                        updated_at=datetime.fromisoformat(issue_data.get("updated_at", datetime.now().isoformat())),
                        source_fingerprint=issue_data.get("source_fingerprint", ""),
                        source_location_key=issue_data.get("source_location_key", ""),
                    )
                    open_prs.append(github_issue)
                
                repo_path = repo_data.get("repo_full_name", repo_key)
                repo_name = repo_path.split("/")[-1] if "/" in repo_path else repo_path
                
                repo_state = RepoState(
                    path=repo_path,
                    name=repo_name,
                    issues=issues,
                    open_prs=open_prs,
                    last_scan=datetime.fromisoformat(repo_data["last_scan"]) if repo_data.get("last_scan") else None,
                )
                state.repos.append(repo_state)
                state.total_issues += len(issues)
        
        return state
    
    def save(self, path: Path):
        # Update last_run and totals before saving
        self.last_run = datetime.now()
        self.total_issues = sum(len(repo.issues) for repo in self.repos)
        self.fixed_issues = sum(1 for repo in self.repos for issue in repo.issues if issue.severity in [Severity.LOW, Severity.MEDIUM])  # placeholder
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)
    
    @classmethod
    def load(cls, path: Path) -> "BugHuntState":
        if not path.exists():
            return cls()
        with open(path) as f:
            return cls.from_dict(json.load(f))
    
    def get_repo(self, repo_path: str) -> Optional[RepoState]:
        """Get repo state by path (repo_full_name)."""
        for repo in self.repos:
            if repo.path == repo_path:
                return repo
        return None
    
    def get_or_create_repo(self, repo_path: str, repo_name: str = None) -> RepoState:
        """Get existing repo state or create new one."""
        repo = self.get_repo(repo_path)
        if repo is None:
            if repo_name is None:
                repo_name = repo_path.split("/")[-1] if "/" in repo_path else repo_path
            repo = RepoState(path=repo_path, name=repo_name)
            self.repos.append(repo)
        return repo
    
    def remove_repo(self, repo_path: str) -> bool:
        """Remove a repo from state."""
        for i, repo in enumerate(self.repos):
            if repo.path == repo_path:
                self.repos.pop(i)
                return True
        return False
