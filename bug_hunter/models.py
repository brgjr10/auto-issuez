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
    FIXED = "fixed"  # Auto-detected as fixed


@dataclass
class CodeIssue:
    """Represents a detected code issue."""
    file_path: str
    line_number: int
    column: int
    rule_id: str
    message: str
    severity: Severity
    tool: str  # ruff, bandit, semgrep, etc.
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
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "GitHubIssue":
        issue = cls(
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
        )
        return issue


@dataclass
class RepoState:
    """Tracks state for a single repository."""
    repo_full_name: str
    known_issues: dict[str, GitHubIssue] = field(default_factory=dict)  # fingerprint -> issue
    last_scan: Optional[datetime] = None
    last_commit_sha: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "repo_full_name": self.repo_full_name,
            "known_issues": {fp: issue.to_dict() for fp, issue in self.known_issues.items()},
            "last_scan": self.last_scan.isoformat() if self.last_scan else None,
            "last_commit_sha": self.last_commit_sha,
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "RepoState":
        state = cls(
            repo_full_name=data["repo_full_name"],
            last_scan=datetime.fromisoformat(data["last_scan"]) if data.get("last_scan") else None,
            last_commit_sha=data.get("last_commit_sha"),
        )
        state.known_issues = {
            fp: GitHubIssue.from_dict(issue_data) 
            for fp, issue_data in data.get("known_issues", {}).items()
        }
        return state


@dataclass
class BugHuntState:
    """Global state for bug hunter."""
    repos: dict[str, RepoState] = field(default_factory=dict)  # repo_full_name -> state
    version: int = 1
    
    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "repos": {name: state.to_dict() for name, state in self.repos.items()},
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "BugHuntState":
        state = cls(version=data.get("version", 1))
        state.repos = {
            name: RepoState.from_dict(repo_data) 
            for name, repo_data in data.get("repos", {}).items()
        }
        return state
    
    def save(self, path: Path):
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)
    
    @classmethod
    def load(cls, path: Path) -> "BugHuntState":
        if not path.exists():
            return cls()
        with open(path) as f:
            return cls.from_dict(json.load(f))