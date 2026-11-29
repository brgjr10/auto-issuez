#!/usr/bin/env bash
# Install script for local development

set -euo pipefail

echo "Setting up gh-personal-bug-hunt-ci..."

# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Upgrade pip
pip install --upgrade pip

# Install dependencies
pip install -r requirements.txt

# Install package in editable mode
pip install -e .

# Install pre-commit hooks
if command -v pre-commit &> /dev/null; then
    pre-commit install
fi

echo "Setup complete!"
echo ""
echo "To run locally:"
echo "  export GITHUB_TOKEN=your_token_here"
echo "  export TARGET_REPOS=owner/repo1,owner/repo2  # optional"
echo "  python -m bug_hunter.main"
echo ""
echo "For dry run:"
echo "  DRY_RUN=true python -m bug_hunter.main"