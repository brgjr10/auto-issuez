"""
Notifications - Slack, Discord, Email, Webhooks.
"""
import logging
import json
import httpx
from typing import Optional
from dataclasses import dataclass
from bug_hunter.main import HuntResult

logger = logging.getLogger(__name__)


@dataclass
class NotificationConfig:
    """Configuration for a notification channel."""
    enabled: bool = True
    # Slack
    slack_webhook_url: Optional[str] = None
    slack_channel: Optional[str] = None
    slack_username: str = "Bug Hunter"
    slack_icon_emoji: str = ":bug:"
    # Discord
    discord_webhook_url: Optional[str] = None
    discord_username: str = "Bug Hunter"
    discord_avatar_url: Optional[str] = None
    # Email (via webhook or SMTP)
    email_webhook_url: Optional[str] = None
    email_to: Optional[str] = None
    # Generic webhook
    webhook_url: Optional[str] = None
    webhook_secret: Optional[str] = None
    # Filters
    notify_on_issues_created: bool = True
    notify_on_issues_closed: bool = True
    notify_on_errors: bool = True
    min_severity: str = "medium"  # Only notify for issues >= this severity
    repos: Optional[list[str]] = None  # Only notify for these repos (None = all)


class Notifier:
    """Sends notifications to multiple channels."""
    
    def __init__(self, config: NotificationConfig):
        self.config = config
        self.client = httpx.AsyncClient(timeout=30.0)
    
    async def notify(self, result: HuntResult, repo_results: dict = None):
        """Send notifications based on hunt results."""
        if not self._should_notify(result):
            return
        
        tasks = []
        
        if self.config.slack_webhook_url:
            tasks.append(self._send_slack(result, repo_results))
        
        if self.config.discord_webhook_url:
            tasks.append(self._send_discord(result, repo_results))
        
        if self.config.email_webhook_url:
            tasks.append(self._send_email(result, repo_results))
        
        if self.config.webhook_url:
            tasks.append(self._send_webhook(result, repo_results))
        
        if tasks:
            import asyncio
            await asyncio.gather(*tasks, return_exceptions=True)
    
    def _should_notify(self, result: HuntResult) -> bool:
        """Check if we should send notification."""
        if not self.config.enabled:
            return False
        
        # Notify if any issues created/closed or errors
        if self.config.notify_on_issues_created and result.issues_created > 0:
            return True
        if self.config.notify_on_issues_closed and result.issues_closed > 0:
            return True
        if self.config.notify_on_errors and result.errors > 0:
            return True
        
        return False
    
    async def _send_slack(self, result: HuntResult, repo_results: dict):
        """Send notification to Slack."""
        blocks = self._build_slack_blocks(result, repo_results)
        
        payload = {
            "channel": self.config.slack_channel,
            "username": self.config.slack_username,
            "icon_emoji": self.config.slack_icon_emoji,
            "blocks": blocks,
        }
        
        try:
            resp = await self.client.post(self.config.slack_webhook_url, json=payload)
            resp.raise_for_status()
            logger.info("Slack notification sent")
        except Exception as e:
            logger.error(f"Failed to send Slack notification: {e}")
    
    def _build_slack_blocks(self, result: HuntResult, repo_results: dict) -> list:
        """Build Slack Block Kit message."""
        status_emoji = "✅" if result.errors == 0 else "❌"
        
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{status_emoji} Bug Hunt Complete",
                    "emoji": True
                }
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Repos Scanned:*\n{result.repos_scanned}"},
                    {"type": "mrkdwn", "text": f"*New Issues:*\n{result.issues_created}"},
                    {"type": "mrkdwn", "text": f"*Auto-Closed:*\n{result.issues_closed}"},
                    {"type": "mrkdwn", "text": f"*Duplicates Skipped:*\n{result.duplicates_skipped}"},
                    {"type": "mrkdwn", "text": f"*Errors:*\n{result.errors}"},
                ]
            }
        ]
        
        if repo_results:
            # Add per-repo details for repos with issues
            repo_details = []
            for repo_name, repo_result in repo_results.items():
                if isinstance(repo_result, dict) and (repo_result.get("issues_created", 0) > 0 or repo_result.get("issues_closed", 0) > 0):
                    repo_details.append(
                        f"• {repo_name}: +{repo_result.get('issues_created', 0)} 🔴 -{repo_result.get('issues_closed', 0)} 🟢"
                    )
            
            if repo_details:
                blocks.append({
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": "*Per-Repository:*\n" + "\n".join(repo_details[:10])
                    }
                })
        
        blocks.append({
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": "gh-personal-bug-hunt-ci • Automated bug hunting"}]
        })
        
        return blocks
    
    async def _send_discord(self, result: HuntResult, repo_results: dict):
        """Send notification to Discord."""
        color = 0x00ff00 if result.errors == 0 else 0xff0000
        
        embed = {
            "title": "🐛 Bug Hunt Complete",
            "color": color,
            "fields": [
                {"name": "Repos Scanned", "value": str(result.repos_scanned), "inline": True},
                {"name": "New Issues", "value": str(result.issues_created), "inline": True},
                {"name": "Auto-Closed", "value": str(result.issues_closed), "inline": True},
                {"name": "Duplicates Skipped", "value": str(result.duplicates_skipped), "inline": True},
                {"name": "Errors", "value": str(result.errors), "inline": True},
            ],
            "footer": {"text": "gh-personal-bug-hunt-ci"}
        }
        
        if repo_results:
            repo_lines = []
            for repo_name, repo_result in repo_results.items():
                if isinstance(repo_result, dict) and (repo_result.get("issues_created", 0) > 0 or repo_result.get("issues_closed", 0) > 0):
                    repo_lines.append(f"**{repo_name}**: +{repo_result.get('issues_created', 0)} 🔴 -{repo_result.get('issues_closed', 0)} 🟢")
            
            if repo_lines:
                embed["fields"].append({
                    "name": "Per-Repository",
                    "value": "\n".join(repo_lines[:10]),
                    "inline": False
                })
        
        payload = {
            "username": self.config.discord_username,
            "avatar_url": self.config.discord_avatar_url,
            "embeds": [embed]
        }
        
        try:
            resp = await self.client.post(self.config.discord_webhook_url, json=payload)
            resp.raise_for_status()
            logger.info("Discord notification sent")
        except Exception as e:
            logger.error(f"Failed to send Discord notification: {e}")
    
    async def _send_email(self, result: HuntResult, repo_results: dict):
        """Send email via webhook."""
        subject = f"Bug Hunt: {result.issues_created} new, {result.issues_closed} closed, {result.errors} errors"
        
        body = f"""
Bug Hunt Summary
================
Repos Scanned: {result.repos_scanned}
New Issues Created: {result.issues_created}
Issues Auto-Closed: {result.issues_closed}
Duplicates Skipped: {result.duplicates_skipped}
Errors: {result.errors}
"""
        
        if repo_results:
            body += "\nPer-Repository:\n"
            for repo_name, repo_result in repo_results.items():
                if isinstance(repo_result, dict):
                    body += f"  {repo_name}: +{repo_result.get('issues_created', 0)} -{repo_result.get('issues_closed', 0)} (errors: {repo_result.get('errors', 0)})\n"
        
        payload = {
            "to": self.config.email_to,
            "subject": subject,
            "body": body,
        }
        
        try:
            resp = await self.client.post(self.config.email_webhook_url, json=payload)
            resp.raise_for_status()
            logger.info("Email notification sent")
        except Exception as e:
            logger.error(f"Failed to send email notification: {e}")
    
    async def _send_webhook(self, result: HuntResult, repo_results: dict):
        """Send generic webhook."""
        payload = {
            "event": "bug_hunt_complete",
            "timestamp": result.__dict__.get("timestamp", ""),
            "summary": {
                "repos_scanned": result.repos_scanned,
                "issues_created": result.issues_created,
                "issues_closed": result.issues_closed,
                "duplicates_skipped": result.duplicates_skipped,
                "errors": result.errors,
            },
            "repo_results": repo_results,
        }
        
        headers = {"Content-Type": "application/json"}
        if self.config.webhook_secret:
            import hmac
            import hashlib
            signature = hmac.new(
                self.config.webhook_secret.encode(),
                json.dumps(payload).encode(),
                hashlib.sha256
            ).hexdigest()
            headers["X-Signature"] = f"sha256={signature}"
        
        try:
            resp = await self.client.post(self.config.webhook_url, json=payload, headers=headers)
            resp.raise_for_status()
            logger.info("Webhook notification sent")
        except Exception as e:
            logger.error(f"Failed to send webhook notification: {e}")
    
    async def close(self):
        await self.client.aclose()


def create_notifier_from_env() -> Optional[Notifier]:
    """Create notifier from environment variables."""
    import os
    
    config = NotificationConfig(
        enabled=os.environ.get("NOTIFY_ENABLED", "true").lower() == "true",
        slack_webhook_url=os.environ.get("SLACK_WEBHOOK_URL"),
        slack_channel=os.environ.get("SLACK_CHANNEL"),
        discord_webhook_url=os.environ.get("DISCORD_WEBHOOK_URL"),
        email_webhook_url=os.environ.get("EMAIL_WEBHOOK_URL"),
        email_to=os.environ.get("EMAIL_TO"),
        webhook_url=os.environ.get("WEBHOOK_URL"),
        webhook_secret=os.environ.get("WEBHOOK_SECRET"),
        notify_on_issues_created=os.environ.get("NOTIFY_ON_CREATED", "true").lower() == "true",
        notify_on_issues_closed=os.environ.get("NOTIFY_ON_CLOSED", "true").lower() == "true",
        notify_on_errors=os.environ.get("NOTIFY_ON_ERRORS", "true").lower() == "true",
        min_severity=os.environ.get("NOTIFY_MIN_SEVERITY", "medium"),
        repos=os.environ.get("NOTIFY_REPOS", "").split(",") if os.environ.get("NOTIFY_REPOS") else None,
    )
    
    # Check if any notification method is configured
    if not any([config.slack_webhook_url, config.discord_webhook_url, config.email_webhook_url, config.webhook_url]):
        return None
    
    return Notifier(config)