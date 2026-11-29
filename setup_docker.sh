"""
Docker support for running bug hunter in containers.
"""

# Dockerfile
cat > Dockerfile << 'EOF'
FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install scanning tools
RUN pip install --no-cache-dir ruff bandit semgrep

# Copy application
COPY . .

# Run as non-root user
RUN useradd -m -u 1000 buguser && chown -R buguser:buguser /app
USER buguser

ENTRYPOINT ["python", "-m", "bug_hunter.main"]
EOF

# docker-compose.yml
cat > docker-compose.yml << 'EOF'
version: '3.8'

services:
  bug-hunter:
    build: .
    environment:
      - GITHUB_TOKEN=${GITHUB_TOKEN}
      - TARGET_REPOS=${TARGET_REPOS:-}
      - DRY_RUN=${DRY_RUN:-false}
      - LOG_LEVEL=${LOG_LEVEL:-INFO}
    volumes:
      - ./reports:/app/reports
      - ./.bug_hunt_state.json:/app/.bug_hunt_state.json
    restart: "no"

  # For scheduled runs via cron
  bug-hunter-cron:
    build: .
    environment:
      - GITHUB_TOKEN=${GITHUB_TOKEN}
      - TARGET_REPOS=${TARGET_REPOS:-}
      - DRY_RUN=${DRY_RUN:-false}
      - LOG_LEVEL=${LOG_LEVEL:-INFO}
    volumes:
      - ./reports:/app/reports
      - ./.bug_hunt_state.json:/app/.bug_hunt_state.json
    entrypoint: ["sh", "-c", "while true; do python -m bug_hunter.main; sleep 21600; done"]
    restart: unless-stopped
EOF

echo "Docker files created!"