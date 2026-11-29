"""
Tests for config module.
"""
import pytest
import os
from pathlib import Path

from bug_hunter.config import BugHunterConfig, RepoConfig


class TestRepoConfig:
    def test_full_name_property(self):
        config = RepoConfig(owner="myorg", name="myrepo")
        assert config.full_name == "myorg/myrepo"
    
    def test_defaults(self):
        config = RepoConfig(owner="org", name="repo")
        assert config.enabled is True
        assert "**/*.py" in config.scan_patterns
        assert "**/node_modules/**" in config.exclude_patterns
        assert config.severity_threshold == "medium"
        assert config.max_issues_per_run == 50
        assert config.auto_close_fixed is True
        assert "bug" in config.labels
        assert "automated" in config.labels


class TestBugHunterConfig:
    def test_from_env_minimal(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "test_token")
        config = BugHunterConfig.from_env()
        assert config.github_token == "test_token"
        assert config.repos == []
        assert config.dry_run is False
        assert config.log_level == "INFO"
    
    def test_from_env_with_repos(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "test_token")
        monkeypatch.setenv("TARGET_REPOS", "owner1/repo1, owner2/repo2")
        config = BugHunterConfig.from_env()
        assert len(config.repos) == 2
        assert config.repos[0].owner == "owner1"
        assert config.repos[0].name == "repo1"
        assert config.repos[1].owner == "owner2"
        assert config.repos[1].name == "repo2"
    
    def test_from_env_dry_run(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "test_token")
        monkeypatch.setenv("DRY_RUN", "true")
        config = BugHunterConfig.from_env()
        assert config.dry_run is True
    
    def test_from_env_missing_token(self, monkeypatch):
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        with pytest.raises(ValueError, match="GITHUB_TOKEN"):
            BugHunterConfig.from_env()
    
    def test_from_file(self, tmp_path):
        config_file = tmp_path / "config.yaml"
        config_file.write_text("""
github_token: "test_token"
global_severity_threshold: "high"
max_total_issues_per_run: 100
dry_run: true
repos:
  - owner: "testorg"
    name: "testrepo"
    severity_threshold: "critical"
    max_issues_per_run: 10
""")
        config = BugHunterConfig.from_file(config_file)
        assert config.github_token == "test_token"
        assert config.global_severity_threshold == "high"
        assert config.max_total_issues_per_run == 100
        assert config.dry_run is True
        assert len(config.repos) == 1
        assert config.repos[0].owner == "testorg"
        assert config.repos[0].severity_threshold == "critical"
        assert config.repos[0].max_issues_per_run == 10


if __name__ == "__main__":
    pytest.main([__file__, "-v"])