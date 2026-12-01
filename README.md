# Auto-Issuez Bug Hunter

Automated bug detection and fixing for GitHub repositories using multiple linters (ruff, eslint, golangci-lint, clippy) with auto-fix and PR creation capabilities.

## Features

- **Multi-language support**: Python (ruff), JavaScript/TypeScript (eslint), Go (golangci-lint), Rust (clippy)
- **Auto-fix**: Automatically applies fixes for supported linter issues
- **PR creation**: Creates pull requests with fixes on a dedicated branch
- **State persistence**: Tracks issues across runs to avoid duplicates
- **Configurable**: Per-repository tool selection and settings

## Quick Start

### 1. Create Environment File

Create a `.env` file in the project root:

```bash
cp .env.example .env
```

Edit `.env` and add your GitHub token:

```env
GITHUB_TOKEN=ghp_your_token_here
```

### 2. Configure Repositories

Edit `bug_hunter_config.json` to add/remove repositories and configure tools:

```json
{
  "repos": [
    {
      "path": "owner/repo",
      "name": "repo-name",
      "enabled": true,
      "tools": ["ruff", "eslint"],
      "auto_fix": true,
      "create_pr": true,
      "branch_prefix": "bugfix/"
    }
  ],
  "github_token": null,
  "github_owner": "your-username",
  "default_branch": "main"
}
```

The `github_token` in config can be overridden by the `GITHUB_TOKEN` environment variable.

### 3. Run with Docker Compose (CI/CD)

```bash
# Build and run once (exits after single scan)
docker-compose up --build

# Run without rebuilding
docker-compose up

# Run in detached mode
docker-compose up -d

# View logs
docker-compose logs -f
```

The container runs a single scan and exits (no loop), making it suitable for CI/CD pipelines.

### 4. Run Locally (Development)

```bash
# Install dependencies
pip install -r requirements.txt

# Run scan once
python -m bug_hunter --config bug_hunter_config.json --state .bug_hunt_state.json --fix --create-pr

# Run in loop (default entrypoint behavior)
./entrypoint.sh
```

## Docker Compose Details

### Services

| Service | Description |
|---------|-------------|
| `bug-hunter` | Main bug hunter service |

### Volumes

| Host Path | Container Path | Purpose |
|-----------|----------------|---------|
| `./.bug_hunt_state.json` | `/data/.bug_hunt_state.json` | Persists scan state across runs |

### Environment Variables

Loaded from `.env` file:

| Variable | Required | Description |
|----------|----------|-------------|
| `GITHUB_TOKEN` | Yes | GitHub personal access token with repo permissions |

### Command Override

The default `entrypoint.sh` runs in a loop. For CI/CD, docker-compose.yml overrides the command to run a single scan:

```yaml
command: >
  python -m bug_hunter
  --config /app/bug_hunter_config.json
  --state /data/.bug_hunt_state.json
  --fix
  --create-pr
```

## CI/CD Integration

### GitHub Actions Example

```yaml
name: Bug Hunter Scan

on:
  schedule:
    - cron: '0 2 * * *'  # Daily at 2 AM
  workflow_dispatch:

jobs:
  bug-hunter:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Run Bug Hunter
        run: docker-compose up --build --abort-on-container-exit
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

### GitLab CI Example

```yaml
bug_hunter:
  stage: test
  image: docker:latest
  services:
    - docker:dind
  variables:
    DOCKER_HOST: tcp://docker:2375
  before_script:
    - docker-compose build
  script:
    - docker-compose up --abort-on-container-exit
  only:
    - schedules
    - main
```

## Configuration Reference

### Repository Config

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `path` | string | - | GitHub repository (owner/repo) |
| `name` | string | - | Display name |
| `enabled` | boolean | `true` | Enable/disable scanning |
| `tools` | array | `[]` | Linters to run: `ruff`, `eslint`, `golangci-lint`, `clippy` |
| `auto_fix` | boolean | `true` | Apply automatic fixes |
| `create_pr` | boolean | `true` | Create PR for fixes |
| `branch_prefix` | string | `bugfix/` | Branch prefix for fix PRs |
| `exclude_patterns` | array | `[]` | Glob patterns to exclude |

### Global Config

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `github_token` | string/null | `null` | GitHub token (env var takes precedence) |
| `github_owner` | string | - | GitHub owner for default context |
| `default_branch` | string | `main` | Default branch for PRs |
| `max_issues_per_pr` | integer | `10` | Max issues per PR |
| `scan_interval_hours` | integer | `24` | Scan interval (for loop mode) |
| `state_file` | string | `.bug_hunt_state.json` | State file path |
| `log_level` | string | `INFO` | Logging level |

## State File

The `.bug_hunt_state.json` tracks:
- Previously seen issues (to avoid duplicate PRs)
- Fix status per issue
- Open PRs per repository
- Scan timestamps and statistics

Mount this as a volume to persist state across container runs.

## Requirements

- Docker & Docker Compose
- GitHub token with `repo` scope
- Repositories must be accessible by the token

## License

MIT
