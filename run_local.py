#!/usr/bin/env python3
"""
Development helper script to run the bug hunter locally.
"""
import os
import sys
import asyncio
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from bug_hunter.main import main
from bug_hunter.config import BugHunterConfig


def setup_env():
    """Set up environment for local development."""
    # Load .env file if exists
    env_file = Path(__file__).parent / ".env"
    if env_file.exists():
        from dotenv import load_dotenv
        load_dotenv(env_file)
    
    # Ensure required env vars
    if not os.environ.get("GITHUB_TOKEN"):
        print("Error: GITHUB_TOKEN not set")
        print("Create a .env file with GITHUB_TOKEN=your_token")
        print("Or export GITHUB_TOKEN=your_token")
        sys.exit(1)


if __name__ == "__main__":
    setup_env()
    asyncio.run(main())