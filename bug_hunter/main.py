"""
Core bug hunter orchestration - Full featured catch-all edition.
"""
import asyncio
import logging
import os
import json
import shutil
from pathlib import Path
from typing import Optional
from dataclasses import dataclass
from datetime import datetime

from bug_hunter.config import BugHunterConfig, RepoConfig
from bug_hunter.github_client import GitHubClient, IssueCreationResult
from bug_hunter.repo_manager import RepositoryManager
from bug_hunter.scanners import CompositeScanner
from bug_hunter.models import (
    BugHuntState, RepoState, CodeIssue, GitHubIssue, IssueStatus, Severity
)
from bug_hunter.auto_fix import AutoFixer, IncrementalScanner
# Notifier imported lazily to avoid circular import
from bug_hunter.compliance import LicenseScanner, SBOMGenerator, ProvenanceScanner
from bug_hunter.dashboard import generate_dashboard

logger = logging.getLogger(__name__)


@dataclass
class HuntResult:
    repos_scanned: int = 0
    issues_created: int = 0
    issues_closed: int = 0
    duplicates_skipped: int = 0
    errors: int = 0
    auto_fix_prs: int = 0
    repo_results: dict = None
    
    def __post_init__(self):
        if self.repo_results is None:
            self.repo_results = {}


class BugHunter:
    """Main bug hunter orchestration class."""
    
    def __init__(self, config: BugHunterConfig):
        self.config = config
        self.github = GitHubClient(config.github_token)
        self.repo_manager = RepositoryManager()
        self.state = BugHuntState.load(Path(config.state_file))
        
        # Initialize components
        self.auto_fixer = AutoFixer(self.github, {
            "auto_fix_enabled": config.auto_fix_enabled,
            "max_fixes_per_pr": config.max_fixes_per_pr,
            "auto_fix_require_review": config.auto_fix_require_review,
        }) if config.auto_fix_enabled else None
        
        self.incremental_scanner = IncrementalScanner(
            self.github, self.repo_manager, None
        ) if config.incremental_enabled else None
        
        self.notifier = None
        if config.notify_enabled:
            try:
                from bug_hunter.notifications import create_notifier_from_env
                self.notifier = create_notifier_from_env()
            except Exception as e:
                logger.warning(f"Failed to create notifier: {e}")
        
        # Compliance scanners
        self.license_scanner = LicenseScanner() if config.enable_license_check else None
        self.sbom_generator = SBOMGenerator() if config.enable_sbom else None
        self.provenance_scanner = ProvenanceScanner() if config.enable_provenance else None
        
        # Dashboard
        self.dashboard_enabled = config.dashboard_enabled
        self.dashboard_output = Path(config.dashboard_output)
        self.reports_dir = Path(config.reports_dir)
    
    async def run(self) -> HuntResult:
        """Run the complete bug hunt cycle."""
        result = HuntResult()
        
        # Get repos to scan
        repos_to_scan = await self._get_repos_to_scan()
        logger.info(f"Will scan {len(repos_to_scan)} repositories")
        
        for repo_config in repos_to_scan:
            try:
                repo_result = await self._scan_repository(repo_config)
                result.repo_results[repo_config.full_name] = repo_result
                result.repos_scanned += 1
                result.issues_created += repo_result.get("issues_created", 0)
                result.issues_closed += repo_result.get("issues_closed", 0)
                result.duplicates_skipped += repo_result.get("duplicates_skipped", 0)
                result.errors += repo_result.get("errors", 0)
                result.auto_fix_prs += repo_result.get("auto_fix_prs", 0)
            except Exception as e:
                logger.error(f"Failed to scan {repo_config.full_name}: {e}")
                result.errors += 1
                result.repo_results[repo_config.full_name] = {"error": str(e)}
        
        # Save state
        self.state.save(Path(self.config.state_file))
        
        # Generate dashboard
        if self.dashboard_enabled:
            try:
                generate_dashboard(Path(self.config.state_file), self.dashboard_output)
                logger.info(f"Dashboard generated at {self.dashboard_output}")
            except Exception as e:
                logger.warning(f"Failed to generate dashboard: {e}")
        
        # Send notifications
        if self.notifier:
            try:
                await self.notifier.notify(result, result.repo_results)
            except Exception as e:
                logger.warning(f"Failed to send notifications: {e}")
        
        # Cleanup old reports
        self._cleanup_old_reports()
        
        return result
    
    def _cleanup_old_reports(self):
        """Remove old report files beyond retention period."""
        if not self.reports_dir.exists():
            return
        
        import time
        cutoff = time.time() - (self.config.keep_reports_days * 86400)
        for report_file in self.reports_dir.glob("hunt_report_*"):
            if report_file.stat().st_mtime < cutoff:
                try:
                    report_file.unlink()
                except Exception:
                    pass
    
    async def _get_repos_to_scan(self) -> list[RepoConfig]:
        """Get list of repositories to scan."""
        if self.config.repos:
            return [r for r in self.config.repos if r.enabled]
        
        # Auto-discover accessible repos
        all_repos = self.github.get_accessible_repos()
        repos = []
        for repo in all_repos:
            if not repo.archived and not repo.disabled:
                repos.append(RepoConfig(owner=repo.owner.login, name=repo.name))
        return repos
    
    async def _scan_repository(self, repo_config: RepoConfig) -> dict:
        """Scan a single repository with all enabled scanners."""
        logger.info(f"Scanning {repo_config.full_name}...")
        
        repo_result = {
            "issues_created": 0,
            "issues_closed": 0,
            "duplicates_skipped": 0,
            "errors": 0,
            "scanned_issues": 0,
            "auto_fix_prs": 0,
            "compliance_issues": 0,
        }
        
        # Get or create repo state
        repo_state = self.state.get_or_create_repo(repo_config.full_name)
        
        # Clone/update repository
        try:
            repo_path = self.repo_manager.clone_or_update(repo_config, self.config.github_token)
        except Exception as e:
            logger.error(f"Failed to clone {repo_config.full_name}: {e}")
            repo_result["errors"] += 1
            return repo_result
        
        # Get current commit SHA - we could store this in RepoConfig or track separately
        # For now, we'll just scan every time since we don't have last_commit_sha in new schema
        # Could be added back to RepoState if needed
        
        # Run all scanners
        all_issues = []
        
        # Main static analysis scanners
        main_issues = self.repo_manager.scan_repository(repo_path, repo_config)
        all_issues.extend(main_issues)
        logger.info(f"  Main scanners: {len(main_issues)} issues")
        
        # Compliance scanners
        if self.license_scanner:
            try:
                license_result = self.license_scanner.scan(repo_path)
                all_issues.extend(license_result.issues)
                repo_result["compliance_issues"] += len(license_result.issues)
                logger.info(f"  License scanner: {len(license_result.issues)} issues")
            except Exception as e:
                logger.warning(f"License scan failed: {e}")
        
        if self.sbom_generator:
            try:
                sbom_result = self.sbom_generator.scan(repo_path)
                all_issues.extend(sbom_result.issues)
                logger.info(f"  SBOM generator: {len(sbom_result.issues)} issues")
            except Exception as e:
                logger.warning(f"SBOM generation failed: {e}")
        
        if self.provenance_scanner:
            try:
                prov_result = self.provenance_scanner.scan(repo_path)
                all_issues.extend(prov_result.issues)
                logger.info(f"  Provenance scanner: {len(prov_result.issues)} issues")
            except Exception as e:
                logger.warning(f"Provenance scan failed: {e}")
        
        repo_result["scanned_issues"] = len(all_issues)
        
        if not all_issues:
            logger.info(f"  No issues found in {repo_config.full_name}")
            repo_state.last_scan = datetime.now()
            return repo_result
        
        # Get GitHub repo
        try:
            gh_repo = self.github.get_repo(repo_config.owner, repo_config.name)
        except Exception as e:
            logger.error(f"Failed to access GitHub repo {repo_config.full_name}: {e}")
            repo_result["errors"] += 1
            return repo_result
        
        # Ensure labels exist - include all tool labels
        tool_labels = [
            "critical", "high", "medium", "low", "fixed",
            "ruff", "bandit", "semgrep", "eslint", "golangci-lint",
            "clippy", "shellcheck", "hadolint", "gitleaks", "trufflehog",
            "pip-audit", "npm-audit", "govulncheck", "checkov", "trivy",
            "radon", "vulture", "license-check", "sbom", "provenance"
        ]
        labels_map = self.github.ensure_labels(gh_repo, repo_config.labels + tool_labels)
        
        # Track current issue fingerprints for auto-close
        current_fingerprints = set()
        
        # Process each issue
        for issue in all_issues:
            current_fingerprints.add(issue.fingerprint)
            
            # Check if we already have this issue tracked
            existing_tracked = repo_state.get_issue_by_fingerprint(issue.fingerprint)
            
            # Also check open PRs/Issues
            existing_github_issue = repo_state.get_pr_by_fingerprints([issue.fingerprint])
            
            if existing_github_issue and existing_github_issue.state == IssueStatus.OPEN:
                # Issue already exists and is open on GitHub
                pass
            elif existing_github_issue and existing_github_issue.state == IssueStatus.CLOSED:
                # Issue was closed but reappeared - reopen
                if not self.config.dry_run:
                    try:
                        gh_issue = gh_repo.get_issue(number=existing_github_issue.number)
                        if gh_issue.state == "closed":
                            gh_issue.edit(state="open")
                            existing_github_issue.state = IssueStatus.OPEN
                            logger.info(f"  Reopened issue #{existing_github_issue.number}")
                    except Exception as e:
                        logger.error(f"Failed to reopen issue: {e}")
            else:
                # New issue - create it
                if not self.config.dry_run:
                    creation_result = self.github.create_issue(gh_repo, issue, repo_config, labels_map)
                    if creation_result.success:
                        # Store the CodeIssue in repo_state.issues for persistence
                        repo_state.issues.append(issue)
                        # Store the GitHubIssue in repo_state.open_prs
                        repo_state.open_prs.append(creation_result.issue)
                        repo_result["issues_created"] += 1
                        logger.info(f"  Created issue #{creation_result.issue.number}: {issue.rule_id} ({issue.tool})")
                    elif creation_result.is_duplicate:
                        repo_result["duplicates_skipped"] += 1
                        logger.info(f"  Skipped duplicate: {issue.rule_id}")
                    else:
                        repo_result["errors"] += 1
                        logger.error(f"  Failed to create issue: {creation_result.error}")
                else:
                    logger.info(f"  [DRY RUN] Would create issue: {issue.rule_id} in {issue.file_path}")
                    repo_result["issues_created"] += 1
        
        # Auto-close issues that are no longer present
        if repo_config.auto_close_fixed:
            for tracked_issue in repo_state.open_prs:
                if tracked_issue.state == IssueStatus.OPEN and tracked_issue.source_fingerprint not in current_fingerprints:
                    if not self.config.dry_run:
                        closed = self.github.close_issue(gh_repo, tracked_issue.number, "Automatically fixed")
                        if closed:
                            tracked_issue.state = IssueStatus.FIXED
                            repo_result["issues_closed"] += 1
                            logger.info(f"  Auto-closed issue #{tracked_issue.number} (fixed)")
                    else:
                        logger.info(f"  [DRY RUN] Would auto-close issue #{tracked_issue.number}")
                        repo_result["issues_closed"] += 1
        
        # Auto-fix: Create PRs for fixable issues
        if self.auto_fixer and not self.config.dry_run:
            try:
                fixable_issues = [i for i in all_issues if self.auto_fixer.can_auto_fix(i)]
                if fixable_issues:
                    fix_result = self.auto_fixer.create_fix_pr(gh_repo, fixable_issues)
                    if fix_result.success:
                        # Store the PR in repo_state.open_prs as a GitHubIssue
                        repo_state.open_prs.append(GitHubIssue(
                            number=fix_result.pr_number,
                            title=fix_result.pr_title,
                            body=fix_result.pr_body,
                            labels=fix_result.pr_labels,
                            state=IssueStatus.OPEN,
                            url=fix_result.pr_url,
                            repository=repo_config.full_name,
                            source_fingerprint=fixable_issues[0].fingerprint if fixable_issues else "",
                            source_location_key="",
                        ))
                        repo_result["auto_fix_prs"] += 1
                        logger.info(f"  Created auto-fix PR #{fix_result.pr_number}: {fix_result.pr_url}")
            except Exception as e:
                logger.warning(f"Auto-fix failed: {e}")
        
        # Update repo state
        repo_state.last_scan = datetime.now()
        
        return repo_result


async def main():
    """Main entry point."""
    # Setup logging
    log_level = getattr(logging, os.environ.get("LOG_LEVEL", "INFO").upper(), logging.INFO)
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )
    
    # Load config
    config = BugHunterConfig.from_env()
    
    # Run hunter
    hunter = BugHunter(config)
    result = await hunter.run()
    
    # Output results for GitHub Actions
    print(f"repos_scanned={result.repos_scanned}")
    print(f"issues_created={result.issues_created}")
    print(f"issues_closed={result.issues_closed}")
    print(f"duplicates_skipped={result.duplicates_skipped}")
    print(f"errors={result.errors}")
    print(f"auto_fix_prs={result.auto_fix_prs}")
    
    # Set outputs for GitHub Actions
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write(f"repos_scanned={result.repos_scanned}\n")
            f.write(f"issues_created={result.issues_created}\n")
            f.write(f"issues_closed={result.issues_closed}\n")
            f.write(f"duplicates_skipped={result.duplicates_skipped}\n")
            f.write(f"errors={result.errors}\n")
            f.write(f"auto_fix_prs={result.auto_fix_prs}\n")
    
    # Generate reports
    hunter.reports_dir.mkdir(exist_ok=True)
    
    report_file = hunter.reports_dir / f"hunt_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(report_file, "w") as f:
        json.dump({
            "summary": {
                "repos_scanned": result.repos_scanned,
                "issues_created": result.issues_created,
                "issues_closed": result.issues_closed,
                "duplicates_skipped": result.duplicates_skipped,
                "errors": result.errors,
                "auto_fix_prs": result.auto_fix_prs,
            },
            "repo_results": result.repo_results,
            "timestamp": datetime.now().isoformat(),
        }, f, indent=2)
    
    # Markdown report
    md_file = hunter.reports_dir / f"hunt_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    with open(md_file, "w") as f:
        f.write(f"# Bug Hunt Report - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        f.write("## Summary\n\n")
        f.write(f"- **Repos Scanned:** {result.repos_scanned}\n")
        f.write(f"- **New Issues Created:** {result.issues_created}\n")
        f.write(f"- **Issues Auto-Closed (Fixed):** {result.issues_closed}\n")
        f.write(f"- **Duplicates Skipped:** {result.duplicates_skipped}\n")
        f.write(f"- **Auto-Fix PRs Created:** {result.auto_fix_prs}\n")
        f.write(f"- **Errors:** {result.errors}\n\n")
        f.write("## Per-Repository Results\n\n")
        for repo_name, repo_result in result.repo_results.items():
            f.write(f"### {repo_name}\n")
            if "error" in repo_result:
                f.write(f"- **Error:** {repo_result['error']}\n")
            else:
                f.write(f"- Issues Scanned: {repo_result.get('scanned_issues', 0)}\n")
                f.write(f"- Issues Created: {repo_result.get('issues_created', 0)}\n")
                f.write(f"- Issues Closed: {repo_result.get('issues_closed', 0)}\n")
                f.write(f"- Duplicates Skipped: {repo_result.get('duplicates_skipped', 0)}\n")
                f.write(f"- Auto-Fix PRs: {repo_result.get('auto_fix_prs', 0)}\n")
                f.write(f"- Compliance Issues: {repo_result.get('compliance_issues', 0)}\n")
                f.write(f"- Errors: {repo_result.get('errors', 0)}\n")
            f.write("\n")
    
    logger.info(f"Reports saved to {hunter.reports_dir}")


if __name__ == "__main__":
    asyncio.run(main())
