"""
Configuration management for bug hunter - Extended with all features.
"""
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
import yaml

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


@dataclass
class RepoConfig:
    """Configuration for a single repository to scan."""
    owner: str
    name: str
    enabled: bool = True
    scan_patterns: list[str] = field(default_factory=lambda: [
        "**/*.py", "**/*.js", "**/*.jsx", "**/*.ts", "**/*.tsx",
        "**/*.go", "**/*.rs", "**/*.sh", "**/*.bash", "**/*.zsh",
        "**/Dockerfile*", "**/*.dockerfile", "**/*.tf", "**/*.tfvars",
        "**/*.yaml", "**/*.yml", "**/*.json", "**/*.toml"
    ])
    exclude_patterns: list[str] = field(default_factory=lambda: [
        "**/node_modules/**", "**/.git/**", "**/__pycache__/**",
        "**/venv/**", "**/dist/**", "**/build/**", "**/vendor/**",
        "**/.next/**", "**/coverage/**", "**/testdata/**",
        "**/migrations/**", "**/tests/fixtures/**", "**/.venv/**"
    ])
    severity_threshold: str = "medium"  # low, medium, high, critical
    max_issues_per_run: int = 50
    auto_close_fixed: bool = True
    labels: list[str] = field(default_factory=lambda: ["bug", "automated"])
    
    # Per-repo scanner enable/disable
    enable_ruff: bool = True
    enable_bandit: bool = True
    enable_semgrep: bool = True
    enable_eslint: bool = True
    enable_golangci_lint: bool = True
    enable_clippy: bool = True
    enable_shellcheck: bool = True
    enable_hadolint: bool = True
    enable_gitleaks: bool = True
    enable_trufflehog: bool = True
    enable_pip_audit: bool = True
    enable_npm_audit: bool = True
    enable_govulncheck: bool = True
    enable_checkov: bool = True
    enable_trivy: bool = True
    enable_radon: bool = True
    enable_vulture: bool = True
    enable_license_check: bool = True
    enable_sbom: bool = True
    enable_provenance: bool = True
    
    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"


@dataclass
class BugHunterConfig:
    """Main configuration for bug hunter."""
    github_token: str
    repos: list[RepoConfig] = field(default_factory=list)
    global_severity_threshold: str = "medium"
    max_total_issues_per_run: int = 200
    dry_run: bool = False
    state_file: str = ".bug_hunt_state.json"
    log_level: str = "INFO"
    
    # Global scanner enable/disable (overridden by per-repo)
    enable_ruff: bool = True
    enable_bandit: bool = True
    enable_semgrep: bool = True
    enable_eslint: bool = True
    enable_golangci_lint: bool = True
    enable_clippy: bool = True
    enable_shellcheck: bool = True
    enable_hadolint: bool = True
    enable_gitleaks: bool = True
    enable_trufflehog: bool = True
    enable_pip_audit: bool = True
    enable_npm_audit: bool = True
    enable_govulncheck: bool = True
    enable_checkov: bool = True
    enable_trivy: bool = True
    enable_radon: bool = True
    enable_vulture: bool = True
    enable_license_check: bool = True
    enable_sbom: bool = True
    enable_provenance: bool = True
    
    semgrep_rules: str = "auto"  # auto, or path to rules
    
    # Auto-fix configuration
    auto_fix_enabled: bool = True
    max_fixes_per_pr: int = 20
    auto_fix_require_review: bool = True
    
    # Notifications
    notify_enabled: bool = True
    slack_webhook_url: Optional[str] = None
    slack_channel: Optional[str] = None
    discord_webhook_url: Optional[str] = None
    email_webhook_url: Optional[str] = None
    email_to: Optional[str] = None
    webhook_url: Optional[str] = None
    webhook_secret: Optional[str] = None
    notify_on_issues_created: bool = True
    notify_on_issues_closed: bool = True
    notify_on_errors: bool = True
    notify_min_severity: str = "medium"
    notify_repos: Optional[list[str]] = None
    
    # Incremental scanning
    incremental_enabled: bool = False
    incremental_base_branch: str = "main"
    
    # Dashboard
    dashboard_enabled: bool = True
    dashboard_output: str = "dashboard.html"
    
    # Reports
    reports_dir: str = "reports"
    keep_reports_days: int = 30
    
    @classmethod
    def from_env(cls) -> "BugHunterConfig":
        """Load configuration from environment variables."""
        # Prefer GH_PAT (classic PAT with repo scope) for account-wide access
        # Fall back to GITHUB_TOKEN for single-repo workflows
        token = os.environ.get("GH_PAT") or os.environ.get("GITHUB_TOKEN")
        if not token:
            raise ValueError("GH_PAT or GITHUB_TOKEN environment variable is required")
        
        repos = []
        target_repos = os.environ.get("TARGET_REPOS", "").strip()
        if target_repos:
            for repo_str in target_repos.split(","):
                repo_str = repo_str.strip()
                if "/" in repo_str:
                    owner, name = repo_str.split("/", 1)
                    repos.append(RepoConfig(owner=owner, name=name))
        
        def get_bool(key: str, default: bool = True) -> bool:
            val = os.environ.get(key)
            if val is None:
                return default
            return val.lower() == "true"
        
        def get_list(key: str) -> Optional[list[str]]:
            val = os.environ.get(key)
            if not val:
                return None
            return [x.strip() for x in val.split(",") if x.strip()]
        
        return cls(
            github_token=token,
            repos=repos,
            dry_run=os.environ.get("DRY_RUN", "false").lower() == "true",
            log_level=os.environ.get("LOG_LEVEL", "INFO"),
            global_severity_threshold=os.environ.get("GLOBAL_SEVERITY", "medium"),
            max_total_issues_per_run=int(os.environ.get("MAX_TOTAL_ISSUES", "200")),
            
            # Scanners
            enable_ruff=get_bool("ENABLE_RUFF"),
            enable_bandit=get_bool("ENABLE_BANDIT"),
            enable_semgrep=get_bool("ENABLE_SEMGREP"),
            enable_eslint=get_bool("ENABLE_ESLINT"),
            enable_golangci_lint=get_bool("ENABLE_GOLANGCI_LINT"),
            enable_clippy=get_bool("ENABLE_CLIPPY"),
            enable_shellcheck=get_bool("ENABLE_SHELLCHECK"),
            enable_hadolint=get_bool("ENABLE_HADOLINT"),
            enable_gitleaks=get_bool("ENABLE_GITLEAKS"),
            enable_trufflehog=get_bool("ENABLE_TRUFFLEHOG"),
            enable_pip_audit=get_bool("ENABLE_PIP_AUDIT"),
            enable_npm_audit=get_bool("ENABLE_NPM_AUDIT"),
            enable_govulncheck=get_bool("ENABLE_GOVULNCHECK"),
            enable_checkov=get_bool("ENABLE_CHECKOV"),
            enable_trivy=get_bool("ENABLE_TRIVY"),
            enable_radon=get_bool("ENABLE_RADON"),
            enable_vulture=get_bool("ENABLE_VULTURE"),
            enable_license_check=get_bool("ENABLE_LICENSE_CHECK"),
            enable_sbom=get_bool("ENABLE_SBOM"),
            enable_provenance=get_bool("ENABLE_PROVENANCE"),
            semgrep_rules=os.environ.get("SEMGREP_RULES", "auto"),
            
            # Auto-fix
            auto_fix_enabled=get_bool("AUTO_FIX_ENABLED"),
            max_fixes_per_pr=int(os.environ.get("MAX_FIXES_PER_PR", "20")),
            auto_fix_require_review=get_bool("AUTO_FIX_REQUIRE_REVIEW"),
            
            # Notifications
            notify_enabled=get_bool("NOTIFY_ENABLED"),
            slack_webhook_url=os.environ.get("SLACK_WEBHOOK_URL"),
            slack_channel=os.environ.get("SLACK_CHANNEL"),
            discord_webhook_url=os.environ.get("DISCORD_WEBHOOK_URL"),
            email_webhook_url=os.environ.get("EMAIL_WEBHOOK_URL"),
            email_to=os.environ.get("EMAIL_TO"),
            webhook_url=os.environ.get("WEBHOOK_URL"),
            webhook_secret=os.environ.get("WEBHOOK_SECRET"),
            notify_on_issues_created=get_bool("NOTIFY_ON_CREATED"),
            notify_on_issues_closed=get_bool("NOTIFY_ON_CLOSED"),
            notify_on_errors=get_bool("NOTIFY_ON_ERRORS"),
            notify_min_severity=os.environ.get("NOTIFY_MIN_SEVERITY", "medium"),
            notify_repos=get_list("NOTIFY_REPOS"),
            
            # Incremental
            incremental_enabled=get_bool("INCREMENTAL_ENABLED", False),
            incremental_base_branch=os.environ.get("INCREMENTAL_BASE_BRANCH", "main"),
            
            # Dashboard
            dashboard_enabled=get_bool("DASHBOARD_ENABLED"),
            dashboard_output=os.environ.get("DASHBOARD_OUTPUT", "dashboard.html"),
            
            # Reports
            reports_dir=os.environ.get("REPORTS_DIR", "reports"),
            keep_reports_days=int(os.environ.get("KEEP_REPORTS_DAYS", "30")),
        )
    
    @classmethod
    def from_file(cls, path: Path) -> "BugHunterConfig":
        """Load configuration from YAML file."""
        with open(path) as f:
            data = yaml.safe_load(f)
        
        repos = [RepoConfig(**r) for r in data.get("repos", [])]
        return cls(
            github_token=data["github_token"],
            repos=repos,
            global_severity_threshold=data.get("global_severity_threshold", "medium"),
            max_total_issues_per_run=data.get("max_total_issues_per_run", 200),
            dry_run=data.get("dry_run", False),
            state_file=data.get("state_file", ".bug_hunt_state.json"),
            log_level=data.get("log_level", "INFO"),
            enable_ruff=data.get("enable_ruff", True),
            enable_bandit=data.get("enable_bandit", True),
            enable_semgrep=data.get("enable_semgrep", True),
            enable_eslint=data.get("enable_eslint", True),
            enable_golangci_lint=data.get("enable_golangci_lint", True),
            enable_clippy=data.get("enable_clippy", True),
            enable_shellcheck=data.get("enable_shellcheck", True),
            enable_hadolint=data.get("enable_hadolint", True),
            enable_gitleaks=data.get("enable_gitleaks", True),
            enable_trufflehog=data.get("enable_trufflehog", True),
            enable_pip_audit=data.get("enable_pip_audit", True),
            enable_npm_audit=data.get("enable_npm_audit", True),
            enable_govulncheck=data.get("enable_govulncheck", True),
            enable_checkov=data.get("enable_checkov", True),
            enable_trivy=data.get("enable_trivy", True),
            enable_radon=data.get("enable_radon", True),
            enable_vulture=data.get("enable_vulture", True),
            enable_license_check=data.get("enable_license_check", True),
            enable_sbom=data.get("enable_sbom", True),
            enable_provenance=data.get("enable_provenance", True),
            semgrep_rules=data.get("semgrep_rules", "auto"),
            auto_fix_enabled=data.get("auto_fix_enabled", True),
            max_fixes_per_pr=data.get("max_fixes_per_pr", 20),
            auto_fix_require_review=data.get("auto_fix_require_review", True),
            notify_enabled=data.get("notify_enabled", True),
            slack_webhook_url=data.get("slack_webhook_url"),
            slack_channel=data.get("slack_channel"),
            discord_webhook_url=data.get("discord_webhook_url"),
            email_webhook_url=data.get("email_webhook_url"),
            email_to=data.get("email_to"),
            webhook_url=data.get("webhook_url"),
            webhook_secret=data.get("webhook_secret"),
            notify_on_issues_created=data.get("notify_on_issues_created", True),
            notify_on_issues_closed=data.get("notify_on_issues_closed", True),
            notify_on_errors=data.get("notify_on_errors", True),
            notify_min_severity=data.get("notify_min_severity", "medium"),
            notify_repos=data.get("notify_repos"),
            incremental_enabled=data.get("incremental_enabled", False),
            incremental_base_branch=data.get("incremental_base_branch", "main"),
            dashboard_enabled=data.get("dashboard_enabled", True),
            dashboard_output=data.get("dashboard_output", "dashboard.html"),
            reports_dir=data.get("reports_dir", "reports"),
            keep_reports_days=data.get("keep_reports_days", 30),
        )


DEFAULT_CONFIG = BugHunterConfig(
    github_token="",
    repos=[],
)