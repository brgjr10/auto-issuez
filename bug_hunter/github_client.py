"""GitHub client for creating PRs and issues."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests


@dataclass
class GitHubClient:
    """Client for GitHub API operations."""

    token: str
    owner: str
    repo: str
    api_base: str = "https://api.github.com"

    def __post_init__(self):
        self.headers = {
            "Authorization": f"token {self.token}",
            "Accept": "application/vnd.github.v3+json",
        }

    def _request(self, method: str, endpoint: str, **kwargs) -> dict[str, Any]:
        """Make a GitHub API request."""
        url = f"{self.api_base}{endpoint}"
        response = requests.request(method, url, headers=self.headers, **kwargs)
        response.raise_for_status()
        return response.json() if response.content else {}

    def get_default_branch(self) -> str:
        """Get the default branch of the repository from GitHub API."""
        repo_info = self._request("GET", f"/repos/{self.owner}/{self.repo}")
        return repo_info.get("default_branch", "main")

    def create_branch(self, branch_name: str, base_branch: str = "main") -> dict[str, Any]:
        """Create a new branch from base branch."""
        base_ref = self._request("GET", f"/repos/{self.owner}/{self.repo}/git/ref/heads/{base_branch}")
        base_sha = base_ref["object"]["sha"]

        return self._request(
            "POST",
            f"/repos/{self.owner}/{self.repo}/git/refs",
            json={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
        )

    def get_file_content(self, path: str, branch: str = "main") -> dict[str, Any] | None:
        """Get file content from repository."""
        try:
            return self._request("GET", f"/repos/{self.owner}/{self.repo}/contents/{path}", params={"ref": branch})
        except requests.HTTPError as e:
            if e.response.status_code == 404:
                return None
            raise

    def update_file(
        self,
        path: str,
        content: str,
        message: str,
        branch: str,
        sha: str | None = None,
    ) -> dict[str, Any]:
        """Update or create a file."""
        data = {
            "message": message,
            "content": base64.b64encode(content.encode()).decode(),
            "branch": branch,
        }
        if sha:
            data["sha"] = sha

        return self._request("PUT", f"/repos/{self.owner}/{self.repo}/contents/{path}", json=data)

    def create_pull_request(
        self,
        title: str,
        body: str,
        head: str,
        base: str = "main",
        labels: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create a pull request."""
        data = {
            "title": title,
            "body": body,
            "head": head,
            "base": base,
        }
        if labels:
            data["labels"] = labels

        return self._request("POST", f"/repos/{self.owner}/{self.repo}/pulls", json=data)

    def add_labels_to_pr(self, pr_number: int, labels: list[str]) -> dict[str, Any]:
        """Add labels to a PR."""
        return self._request(
            "POST",
            f"/repos/{self.owner}/{self.repo}/issues/{pr_number}/labels",
            json={"labels": labels},
        )

    def create_pr_for_fixes(
        self,
        branch_name: str,
        fixes: list[dict[str, Any]],
        base_branch: str = "main",
    ) -> dict[str, Any]:
        """Create a PR with automated fixes."""
        title = f"Auto-fix: {len(fixes)} issues from linters"
        body = self._generate_pr_body(fixes)

        return self.create_pull_request(
            title=title,
            body=body,
            head=branch_name,
            base=base_branch,
            labels=["automated", "bugfix"],
        )

    def _generate_pr_body(self, fixes: list[dict[str, Any]]) -> str:
        """Generate PR body from fixes."""
        lines = [
            "## Automated Bug Fixes",
            "",
            "This PR contains automated fixes from the following linters:",
            "",
        ]

        by_tool: dict[str, list] = {}
        for fix in fixes:
            tool = fix.get("tool", "unknown")
            by_tool.setdefault(tool, []).append(fix)

        for tool, tool_fixes in by_tool.items():
            lines.append(f"### {tool} ({len(tool_fixes)} fixes)")
            for fix in tool_fixes[:10]:
                lines.append(f"- `{fix.get('file', '?')}`:{fix.get('line', '?')} - {fix.get('message', '')}")
            if len(tool_fixes) > 10:
                lines.append(f"- ... and {len(tool_fixes) - 10} more")
            lines.append("")

        lines.extend([
            "",
            "---",
            "*This PR was created automatically by Bug Hunter.*",
        ])

        return "\n".join(lines)

    @classmethod
    def from_env(cls, repo: str | None = None) -> GitHubClient | None:
        """Create client from environment variables."""
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        owner = os.environ.get("GITHUB_OWNER")

        if not token or not owner:
            return None

        if repo is None:
            repo = os.environ.get("GITHUB_REPO", "")

        return cls(token=token, owner=owner, repo=repo)
