# gh-personal-bug-hunt-ci

Automated bug hunter that scans repositories for code issues and creates GitHub issues automatically. 

<img width="1280" height="640" alt="image" src="https://github.com/user-attachments/assets/e6ff3e2d-e2af-4cde-b8c7-0d20ef15966f" />

## Features:
- **18 Scanners**: Python (Ruff, Bandit, Radon, Vulture, pip-audit), JS/TS (ESLint, npm-audit), Go (golangci-lint, govulncheck), Rust (Clippy), Shell (ShellCheck), Docker (Hadolint), Secrets (GitLeaks, TruffleHog), Multi-lang (Semgrep, Trivy), IaC (Checkov), Compliance (Licenses, SBOM, Provenance)
- **Deduplication**: Content-based SHA256 fingerprints prevent duplicate issues
- **Auto-close**: Issues automatically closed when fixed on next poll
- **Auto-fix PRs**: Creates PRs with fixes for auto-fixable issues (Ruff, ESLint, etc.)
- **Incremental PR scanning**: Optionally scan only changed files in PRs
- **Notifications**: Slack, Discord, Email, Webhooks
- **Dashboard**: Single-file HTML, dark theme, deployable to GitHub Pages
- **Cron scheduling**: Runs every 6 hours via GitHub Actions
- **Account-wide or targeted**: Scans all accessible repos or specific list

## Quick Start

### 1. Create Repository
```bash
# Create new repo from this folder
git init
git add .
git commit -m "Initial bug hunter"
gh repo create gh-personal-bug-hunt-ci --private --source=. --push
```

### 2. Add Required Secrets
Go to **Settings → Secrets and variables → Actions** and add:

| Secret | Required | Description |
|--------|----------|-------------|
| `GH_PAT` | **Yes** | Classic PAT with `repo` scope (for account-wide access). Or use `GITHUB_TOKEN` for single-repo only. |
| `TARGET_REPOS` | No | Comma-separated `owner/repo` list (e.g., `myorg/repo1,myorg/repo2`). Empty = all accessible. |
| `DRY_RUN` | No | `true` to test without creating issues |
| `LOG_LEVEL` | No | `DEBUG`, `INFO`, `WARNING`, `ERROR` |

### 3. Optional: Notification Secrets
| Secret | Description |
|--------|-------------|
| `SLACK_WEBHOOK_URL` | Slack incoming webhook URL |
| `SLACK_CHANNEL` | Slack channel (e.g., `#alerts`) |
| `DISCORD_WEBHOOK_URL` | Discord webhook URL |
| `EMAIL_WEBHOOK_URL` | Email webhook endpoint |
| `EMAIL_TO` | Recipient email |
| `WEBHOOK_URL` | Generic webhook URL |
| `WEBHOOK_SECRET` | HMAC secret for webhook verification |
| `NOTIFY_ENABLED` | `true` to enable notifications |

### 4. Optional: Feature Flags
| Secret | Default | Description |
|--------|---------|-------------|
| `AUTO_FIX_ENABLED` | `true` | Create auto-fix PRs |
| `MAX_FIXES_PER_PR` | `20` | Max issues per auto-fix PR |
| `AUTO_FIX_REQUIRE_REVIEW` | `true` | Add `needs-review` label |
| `INCREMENTAL_ENABLED` | `false` | Scan only changed files in PRs |
| `INCREMENTAL_BASE_BRANCH` | `main` | Base branch for incremental |
| `DASHBOARD_ENABLED` | `true` | Generate HTML dashboard |
| `DASHBOARD_OUTPUT` | `dashboard.html` | Dashboard output path |

### 5. Enable GitHub Actions & Pages
- **Actions**: Enable in repo settings
- **Pages**: Settings → Pages → Source: "Deploy from branch" → `gh-pages` / `(root)`

### 6. Trigger
- **Automatic**: Runs every 6 hours (cron)
- **Manual**: Actions tab → "Run workflow" → optional `repos` + `dry_run`

## Configuration

### Config File (`config.yaml`) - Alternative to Secrets
```yaml
github_token: "${{ secrets.GH_PAT }}"
global_severity_threshold: "medium"
max_total_issues_per_run: 200
dry_run: false
state_file: ".bug_hunt_state.json"
log_level: "INFO"

# Global scanner toggles (per-repo can override)
enable_ruff: true
enable_bandit: true
enable_semgrep: true
enable_eslint: true
enable_golangci_lint: true
enable_clippy: true
enable_shellcheck: true
enable_hadolint: true
enable_gitleaks: true
enable_trufflehog: true
enable_pip_audit: true
enable_npm_audit: true
enable_govulncheck: true
enable_checkov: true
enable_trivy: true
enable_radon: true
enable_vulture: true
enable_license_check: true
enable_sbom: true
enable_provenance: true

# Auto-fix
auto_fix_enabled: true
max_fixes_per_pr: 20
auto_fix_require_review: true

# Notifications
notify_enabled: true
slack_webhook_url: "${{ secrets.SLACK_WEBHOOK_URL }}"
slack_channel: "${{ secrets.SLACK_CHANNEL }}"
# ... etc

# Incremental
incremental_enabled: false
incremental_base_branch: "main"

# Dashboard
dashboard_enabled: true
dashboard_output: "dashboard.html"

# Reports
reports_dir: "reports"
keep_reports_days: 30

# Per-repo config (optional)
repos:
  - owner: "myorg"
    name: "my-python-project"
    enabled: true
    scan_patterns:
      - "**/*.py"
      - "**/*.pyi"
    exclude_patterns:
      - "**/node_modules/**"
      - "**/.git/**"
      - "**/__pycache__/**"
      - "**/venv/**"
      - "**/dist/**"
      - "**/build/**"
      - "**/migrations/**"
    severity_threshold: "medium"
    max_issues_per_run: 30
    auto_close_fixed: true
    labels: ["bug", "automated", "python"]
    
    # Per-repo scanner toggles
    enable_ruff: true
    enable_bandit: true
    enable_semgrep: true
    enable_gitleaks: true
    enable_pip_audit: true
    enable_license_check: true
    enable_sbom: true
```

## How It Works

1. **Clone/Update** each target repository (shallow clone, depth=1)
2. **Run all enabled scanners** (18 scanners across languages)
3. **Deduplicate** issues using content-based SHA256 fingerprints
4. **Create GitHub issues** for new findings with rich context
5. **Track state** in `.bug_hunt_state.json` (committed back after each run)
6. **Auto-close** issues when code pattern no longer matches
7. **Auto-fix PRs** for issues with suggested fixes (Ruff, ESLint, etc.)
8. **Generate dashboard** (single HTML file) + deploy to GitHub Pages
9. **Send notifications** (Slack, Discord, Email, Webhook)

## Issue Format

Each created issue includes:
- Tool that found it (Ruff, Bandit, Semgrep, etc.)
- Rule ID and human-readable message
- File path, line number, and code snippet
- Severity label (critical/high/medium/low)
- Suggested fix (when available)
- Confidence score
- Unique fingerprint for tracking

## State Management

The hunter maintains state in `.bug_hunt_state.json` which tracks:
- Known issues per repository (fingerprint → GitHub issue mapping)
- Last scan timestamp
- Last commit SHA scanned

This file is **committed back** to the bug-hunt-ci repository after each run, enabling deduplication and auto-close across polls.

## Dashboard

The dashboard (`dashboard.html`) is a single-file HTML page with:
- Stats cards (total, by severity, repos, tools)
- Filterable issue table (repo, status, severity, tool, search)
- Repository summary table
- Auto-refreshes every 5 minutes
- Dark theme, responsive, no build step

**Deploy to GitHub Pages:**
1. Enable Pages in repo settings → Source: `gh-pages` branch
2. Workflow auto-deploys `dashboard.html` → `gh-pages/index.html`
3. Access at: `https://<owner>.github.io/<repo-name>/`

## Scanners Overview

| Category | Scanners | Languages |
|----------|----------|-----------|
| **Python** | Ruff, Bandit, Radon, Vulture, pip-audit | Python |
| **JavaScript/TS** | ESLint, npm-audit | JS, TS, JSX, TSX |
| **Go** | golangci-lint, govulncheck | Go |
| **Rust** | Clippy | Rust |
| **Shell** | ShellCheck | sh, bash, zsh |
| **Docker** | Hadolint | Dockerfile |
| **Secrets** | GitLeaks, TruffleHog | All (git history + files) |
| **Multi-lang** | Semgrep, Trivy | 30+ languages |
| **IaC** | Checkov | Terraform, K8s, CloudFormation |
| **Compliance** | License Check, SBOM, Provenance | All |

## Customization

### Add Custom Scanner
```python
# In bug_hunter/scanners.py
class MyScanner(BaseScanner):
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        # Your logic
        return ScanResult(issues=[...], errors=[], scanner_name="my_scanner")

# Add to CompositeScanner.SCANNER_CLASSES
```

### Custom Semgrep Rules
```yaml
semgrep_rules: "p/security-audit"  # Semgrep registry
semgrep_rules: "./my-rules/"       # Local rules directory
```

## Requirements

- GitHub PAT with `repo` scope (classic) or fine-grained with:
  - Repository permissions: Issues (R/W), Contents (R/W), Pull requests (R/W)
  - Organization permissions: Read access (for org-wide scanning)
- GitHub Actions enabled
- GitHub Pages enabled (for dashboard)

## GitHub Actions Workflow

Runs on:
- **Schedule**: Every 6 hours (`.github/workflows/auto-issue.yml`)
- **Manual**: `workflow_dispatch` with optional `repos` + `dry_run`

Workflow handles:
- Installing all 18+ scanners
- Running bug hunter
- Committing state file + dashboard
- Deploying dashboard to `gh-pages`
- Uploading reports as artifacts
- Posting summary comment

## License

MIT
