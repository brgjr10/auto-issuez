"""
Module exports for bug_hunter package.
"""
from bug_hunter.config import BugHunterConfig, RepoConfig
from bug_hunter.models import (
    CodeIssue, GitHubIssue, RepoState, BugHuntState,
    Severity, IssueStatus
)
from bug_hunter.scanners import ScanResult
from bug_hunter.github_client import GitHubClient, IssueCreationResult
from bug_hunter.scanners import (
    RuffScanner, BanditScanner, SemgrepScanner,
    ESLintScanner, GoLintScanner, ClippyScanner,
    ShellCheckScanner, HadolintScanner,
    GitLeaksScanner, TruffleHogScanner,
    PipAuditScanner, NpmAuditScanner, GoVulnCheckScanner,
    CheckovScanner, TrivyScanner, RadonScanner, VultureScanner,
    CompositeScanner
)
from bug_hunter.repo_manager import RepositoryManager
from bug_hunter.auto_fix import AutoFixer, IncrementalScanner, FixResult
from bug_hunter.notifications import Notifier, NotificationConfig, create_notifier_from_env
from bug_hunter.compliance import LicenseScanner, SBOMGenerator, ProvenanceScanner, LicenseInfo, SBOMEntry
from bug_hunter.dashboard import generate_dashboard, DashboardGenerator
from bug_hunter.main import BugHunter, HuntResult

__all__ = [
    # Config
    "BugHunterConfig",
    "RepoConfig",
    # Models
    "CodeIssue",
    "GitHubIssue", 
    "RepoState",
    "BugHuntState",
    "Severity",
    "IssueStatus",
    "ScanResult",
    # GitHub Client
    "GitHubClient",
    "IssueCreationResult",
    # Scanners
    "RuffScanner",
    "BanditScanner",
    "SemgrepScanner",
    "ESLintScanner",
    "GoLintScanner",
    "ClippyScanner",
    "ShellCheckScanner",
    "HadolintScanner",
    "GitLeaksScanner",
    "TruffleHogScanner",
    "PipAuditScanner",
    "NpmAuditScanner",
    "GoVulnCheckScanner",
    "CheckovScanner",
    "TrivyScanner",
    "RadonScanner",
    "VultureScanner",
    "CompositeScanner",
    # Repo Manager
    "RepositoryManager",
    # Auto-fix
    "AutoFixer",
    "IncrementalScanner",
    "FixResult",
    # Notifications
    "Notifier",
    "NotificationConfig",
    "create_notifier_from_env",
    # Compliance
    "LicenseScanner",
    "SBOMGenerator",
    "ProvenanceScanner",
    "LicenseInfo",
    "SBOMEntry",
    # Dashboard
    "generate_dashboard",
    "DashboardGenerator",
    # Main
    "BugHunter",
    "HuntResult",
]