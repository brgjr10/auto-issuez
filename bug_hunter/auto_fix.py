"""
Auto-fix PR creation for automatically fixable issues.
"""
import logging
from pathlib import Path
from typing import Optional
from dataclasses import dataclass
from github import Github, GithubException
from github.Repository import Repository
from github.PullRequest import PullRequest

from bug_hunter.models import CodeIssue, Severity

logger = logging.getLogger(__name__)


@dataclass
class FixResult:
    success: bool
    pr_url: Optional[str] = None
    pr_number: Optional[int] = None
    error: Optional[str] = None
    files_changed: list[str] = None
    
    def __post_init__(self):
        if self.files_changed is None:
            self.files_changed = []


class AutoFixer:
    """Creates PRs with automatic fixes for issues that have suggested fixes."""
    
    # Rules that can be auto-fixed by the tools themselves
    AUTO_FIXABLE_RULES = {
        "ruff": {
            # Ruff can fix many things with --fix
            "fixable_prefixes": ["E", "W", "F", "I", "C4", "UP", "B", "SIM", "T20"],
            "fix_command": ["ruff", "check", "--fix", "--output-format=json"],
        },
        "eslint": {
            "fixable_prefixes": [],
            "fix_command": ["npx", "eslint", "--fix", "--format=json"],
        },
        "golangci_lint": {
            "fixable_prefixes": [],
            "fix_command": ["golangci-lint", "run", "--fix"],
        },
        "clippy": {
            "fixable_prefixes": [],
            "fix_command": ["cargo", "clippy", "--fix", "--allow-dirty", "--allow-staged"],
        },
    }
    
    def __init__(self, github_client, config: dict):
        self.github = github_client
        self.config = config
        self.enabled = config.get("auto_fix_enabled", True)
        self.max_fixes_per_pr = config.get("max_fixes_per_pr", 20)
        self.require_review = config.get("auto_fix_require_review", True)
    
    def can_auto_fix(self, issue: CodeIssue) -> bool:
        """Check if an issue can be auto-fixed."""
        if not self.enabled:
            return False
        
        tool_config = self.AUTO_FIXABLE_RULES.get(issue.tool)
        if not tool_config:
            return False
        
        # Check if issue has a suggested fix from the tool
        if issue.suggested_fix:
            return True
        
        # Check if rule prefix is in fixable list
        for prefix in tool_config.get("fixable_prefixes", []):
            if issue.rule_id.startswith(prefix):
                return True
        
        return False
    
    def create_fix_pr(
        self, 
        repo: Repository, 
        issues: list[CodeIssue], 
        base_branch: str = None
    ) -> FixResult:
        """Create a PR with automatic fixes for the given issues."""
        if not issues:
            return FixResult(success=False, error="No issues to fix")
        
        # Filter to only auto-fixable issues
        fixable_issues = [i for i in issues if self.can_auto_fix(i)]
        if not fixable_issues:
            return FixResult(success=False, error="No auto-fixable issues")
        
        # Limit number of fixes per PR
        fixable_issues = fixable_issues[:self.max_fixes_per_pr]
        
        try:
            # Create a new branch
            if base_branch is None:
                base_branch = repo.default_branch
            
            base_ref = repo.get_git_ref(f"heads/{base_branch}")
            branch_name = f"auto-fix/{fixable_issues[0].tool}-{len(fixable_issues)}-issues"
            
            # Check if branch already exists
            try:
                repo.get_git_ref(f"heads/{branch_name}")
                # Branch exists, use a unique name
                import uuid
                branch_name = f"{branch_name}-{uuid.uuid4().hex[:8]}"
            except GithubException:
                pass  # Branch doesn't exist, good
            
            repo.create_git_ref(f"refs/heads/{branch_name}", base_ref.object.sha)
            logger.info(f"Created branch {branch_name}")
            
            # Apply fixes by running the fix commands
            files_changed = self._apply_fixes(repo, branch_name, fixable_issues)
            
            if not files_changed:
                # Clean up branch
                try:
                    repo.get_git_ref(f"heads/{branch_name}").delete()
                except:
                    pass
                return FixResult(success=False, error="No files were changed by auto-fix")
            
            # Create PR
            title = f"🤖 Auto-fix: {len(fixable_issues)} {fixable_issues[0].tool} issues"
            body = self._generate_pr_body(fixable_issues, files_changed)
            
            pr = repo.create_pull(
                title=title,
                body=body,
                head=branch_name,
                base=base_branch,
                draft=False
            )
            
            # Add labels
            try:
                labels = ["automated", "auto-fix", fixable_issues[0].tool]
                if self.require_review:
                    labels.append("needs-review")
                pr.add_to_labels(*labels)
            except:
                pass
            
            logger.info(f"Created auto-fix PR #{pr.number}: {pr.html_url}")
            
            return FixResult(
                success=True,
                pr_url=pr.html_url,
                pr_number=pr.number,
                files_changed=files_changed
            )
            
        except GithubException as e:
            logger.error(f"Failed to create auto-fix PR: {e}")
            return FixResult(success=False, error=str(e))
        except Exception as e:
            logger.error(f"Unexpected error creating auto-fix PR: {e}")
            return FixResult(success=False, error=str(e))
    
    def _apply_fixes(self, repo: Repository, branch_name: str, issues: list[CodeIssue]) -> list[str]:
        """Run auto-fix commands and commit changes."""
        # Group issues by tool
        by_tool = {}
        for issue in issues:
            by_tool.setdefault(issue.tool, []).append(issue)
        
        all_changed = []
        
        for tool, tool_issues in by_tool.items():
            tool_config = self.AUTO_FIXABLE_RULES.get(tool)
            if not tool_config:
                continue
            
            # Get the repo clone path (would need to be passed in or cloned)
            # For now, we'll use the GitHub API to get file contents and apply fixes
            # This is a simplified version - in practice you'd clone the repo
            
            # For each unique file, try to apply fixes
            files_to_fix = set(i.file_path for i in tool_issues)
            
            for file_path in files_to_fix:
                try:
                    changed = self._fix_file_via_api(repo, branch_name, file_path, tool, tool_config)
                    if changed:
                        all_changed.append(file_path)
                except Exception as e:
                    logger.warning(f"Failed to fix {file_path}: {e}")
        
        return all_changed
    
    def _fix_file_via_api(self, repo: Repository, branch_name: str, file_path: str, tool: str, tool_config: dict) -> bool:
        """Fix a single file using the tool's fix capability via GitHub API."""
        # This is a simplified implementation
        # In production, you'd want to clone the repo, run the fix command, and push
        
        # For ruff, we can try to get the file and apply simple fixes
        if tool == "ruff":
            return self._fix_python_file_ruff(repo, branch_name, file_path)
        
        return False
    
    def _fix_python_file_ruff(self, repo: Repository, branch_name: str, file_path: str) -> bool:
        """Apply ruff fixes to a Python file."""
        try:
            # Get current file content
            contents = repo.get_contents(file_path, ref=branch_name)
            current_content = contents.decoded_content.decode('utf-8')
            
            # Write to temp file and run ruff --fix
            import tempfile
            import subprocess
            
            with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
                f.write(current_content)
                temp_path = f.name
            
            try:
                result = subprocess.run(
                    ["ruff", "check", "--fix", "--output-format=json", temp_path],
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                
                # Read the fixed content
                with open(temp_path, 'r') as f:
                    fixed_content = f.read()
                
                if fixed_content != current_content:
                    # Update file via GitHub API
                    repo.update_file(
                        path=file_path,
                        message=f"🤖 Auto-fix: ruff fixes for {file_path}",
                        content=fixed_content,
                        sha=contents.sha,
                        branch=branch_name
                    )
                    return True
            finally:
                import os
                os.unlink(temp_path)
                
        except Exception as e:
            logger.warning(f"Failed to ruff-fix {file_path}: {e}")
        
        return False
    
    def _generate_pr_body(self, issues: list[CodeIssue], files_changed: list[str]) -> str:
        """Generate PR description."""
        by_tool = {}
        for issue in issues:
            by_tool.setdefault(issue.tool, []).append(issue)
        
        body = f"""## 🤖 Automated Fix PR

This PR contains automatic fixes for **{len(issues)} issues** across **{len(files_changed)} files**.

### Issues Fixed by Tool
"""
        for tool, tool_issues in by_tool.items():
            body += f"\n#### {tool} ({len(tool_issues)} issues)\n"
            for issue in tool_issues[:10]:  # Limit to first 10
                body += f"- `{issue.file_path}:{issue.line_number}` - {issue.rule_id}: {issue.message[:80]}\n"
            if len(tool_issues) > 10:
                body += f"- ... and {len(tool_issues) - 10} more\n"
        
        body += f"\n### Files Changed\n"
        for f in files_changed:
            body += f"- `{f}`\n"
        
        body += f"""
---
*This PR was created automatically by gh-personal-bug-hunt-ci.*
*Please review the changes before merging.*
"""
        
        if self.require_review:
            body += "\n⚠️ **Requires review** - This PR has the `needs-review` label."
        
        return body


class IncrementalScanner:
    """Scans only changed files in PRs/commits instead of full repo."""
    
    def __init__(self, github_client, repo_manager, scanner):
        self.github = github_client
        self.repo_manager = repo_manager
        self.scanner = scanner
    
    def get_changed_files(self, repo: Repository, base_sha: str, head_sha: str) -> list[str]:
        """Get list of files changed between two commits."""
        try:
            comparison = repo.compare(base_sha, head_sha)
            return [f.filename for f in comparison.files]
        except GithubException as e:
            logger.error(f"Failed to compare commits: {e}")
            return []
    
    def get_pr_changed_files(self, repo: Repository, pr_number: int) -> list[str]:
        """Get files changed in a PR."""
        try:
            pr = repo.get_pull(pr_number)
            return [f.filename for f in pr.get_files()]
        except GithubException as e:
            logger.error(f"Failed to get PR files: {e}")
            return []
    
    def scan_incremental(
        self, 
        repo_config, 
        changed_files: list[str],
        base_sha: str = None
    ) -> list:
        """Scan only the changed files."""
        # Clone repo at base_sha if provided
        repo_path = self.repo_manager.clone_or_update(repo_config, self.github.config.github_token)
        
        if base_sha:
            # Checkout base commit for comparison
            pass
        
        # Filter scanner patterns to only changed files
        # This would require modifying scanners to accept file lists
        # For now, run full scan but filter results
        all_issues = self.repo_manager.scan_repository(repo_path, repo_config)
        
        # Filter to only changed files
        changed_set = set(changed_files)
        filtered = [i for i in all_issues if i.file_path in changed_set]
        
        return filtered