"""
Compliance & Supply Chain Security - License checking, SBOM, provenance.
"""
import subprocess
import json
import logging
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, field
from bug_hunter.models import CodeIssue, Severity
from bug_hunter.scanners import BaseScanner, ScanResult

logger = logging.getLogger(__name__)


@dataclass
class LicenseInfo:
    """License information for a package."""
    name: str
    version: str
    license: str
    license_url: str = ""
    is_approved: bool = True
    risk_level: str = "low"  # low, medium, high, critical


@dataclass
class SBOMEntry:
    """Software Bill of Materials entry."""
    name: str
    version: str
    type: str  # npm, pypi, go, cargo, maven, etc.
    license: str = ""
    purl: str = ""  # Package URL
    hashes: dict = field(default_factory=dict)
    dependencies: list[str] = field(default_factory=list)


class LicenseScanner(BaseScanner):
    """Scan for license compliance issues."""
    
    # Approved licenses (OSI-approved permissive + copyleft)
    APPROVED_LICENSES = {
        # Permissive
        "MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "Unlicense",
        "CC0-1.0", "Zlib", "Libpng", "OpenSSL", "Python-2.0",
        # Copyleft (may need review)
        "GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "AGPL-3.0", "MPL-2.0",
        "EPL-2.0", "CDDL-1.0",
    }
    
    # Licenses that require special attention
    HIGH_RISK_LICENSES = {
        "GPL-2.0", "GPL-3.0", "AGPL-3.0", "SSPL-1.0", "Commons Clause",
        "Proprietary", "Custom", "No License", "Unknown",
    }
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        # Try multiple license detection tools
        for method in [self._scan_pip_licenses, self._scan_npm_licenses, self._scan_cargo_licenses, self._scan_go_licenses]:
            try:
                method_issues = method(repo_path)
                issues.extend(method_issues)
            except Exception as e:
                errors.append(f"{method.__name__} failed: {e}")
        
        return ScanResult(issues=issues, errors=errors, scanner_name="license-check")
    
    def _scan_pip_licenses(self, repo_path: Path) -> list[CodeIssue]:
        """Scan Python packages for licenses using pip-licenses."""
        issues = []
        req_files = list(repo_path.rglob("requirements*.txt")) + [repo_path / "pyproject.toml"]
        if not any(f.exists() for f in req_files):
            return issues
        
        try:
            result = subprocess.run(
                ["pip-licenses", "--format=json", "--with-urls"],
                capture_output=True, text=True, timeout=60, cwd=repo_path
            )
            
            if result.stdout:
                for pkg in json.loads(result.stdout):
                    license_name = pkg.get("License", "Unknown")
                    risk = self._assess_license_risk(license_name)
                    
                    if risk in ("high", "critical"):
                        issues.append(CodeIssue(
                            file_path="requirements.txt / pyproject.toml",
                            line_number=0,
                            column=0,
                            rule_id="LICENSE-RISK",
                            message=f"Package {pkg.get('Name', '')} {pkg.get('Version', '')} has {risk} risk license: {license_name}",
                            severity=Severity.HIGH if risk == "high" else Severity.CRITICAL,
                            tool="license-check",
                            confidence=0.8,
                        ))
        except FileNotFoundError:
            pass  # pip-licenses not installed
        except Exception as e:
            logger.debug(f"pip-licenses scan failed: {e}")
        
        return issues
    
    def _scan_npm_licenses(self, repo_path: Path) -> list[CodeIssue]:
        """Scan npm packages for licenses."""
        issues = []
        if not (repo_path / "package.json").exists():
            return issues
        
        try:
            result = subprocess.run(
                ["npm", "ls", "--json", "--all"],
                capture_output=True, text=True, timeout=60, cwd=repo_path
            )
            
            if result.stdout:
                data = json.loads(result.stdout)
                self._check_npm_licenses_recursive(data.get("dependencies", {}), issues, repo_path)
        except Exception as e:
            logger.debug(f"npm license scan failed: {e}")
        
        return issues
    
    def _check_npm_licenses_recursive(self, deps: dict, issues: list, repo_path: Path):
        for name, info in deps.items():
            if isinstance(info, dict):
                license_name = info.get("license", "Unknown")
                risk = self._assess_license_risk(license_name)
                
                if risk in ("high", "critical"):
                    issues.append(CodeIssue(
                        file_path="package.json",
                        line_number=0,
                        column=0,
                        rule_id="LICENSE-RISK",
                        message=f"npm package {name} has {risk} risk license: {license_name}",
                        severity=Severity.HIGH if risk == "high" else Severity.CRITICAL,
                        tool="license-check",
                    ))
                
                # Check nested dependencies
                if "dependencies" in info:
                    self._check_npm_licenses_recursive(info["dependencies"], issues, repo_path)
    
    def _scan_cargo_licenses(self, repo_path: Path) -> list[CodeIssue]:
        """Scan Rust crates for licenses using cargo-license."""
        issues = []
        if not (repo_path / "Cargo.toml").exists():
            return issues
        
        try:
            result = subprocess.run(
                ["cargo", "license", "--json"],
                capture_output=True, text=True, timeout=60, cwd=repo_path
            )
            
            if result.stdout:
                for pkg in json.loads(result.stdout):
                    license_name = pkg.get("license", "Unknown")
                    risk = self._assess_license_risk(license_name)
                    
                    if risk in ("high", "critical"):
                        issues.append(CodeIssue(
                            file_path="Cargo.toml",
                            line_number=0,
                            column=0,
                            rule_id="LICENSE-RISK",
                            message=f"Crate {pkg.get('name', '')} {pkg.get('version', '')} has {risk} risk license: {license_name}",
                            severity=Severity.HIGH if risk == "high" else Severity.CRITICAL,
                            tool="license-check",
                        ))
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.debug(f"cargo-license scan failed: {e}")
        
        return issues
    
    def _scan_go_licenses(self, repo_path: Path) -> list[CodeIssue]:
        """Scan Go modules for licenses."""
        issues = []
        if not (repo_path / "go.mod").exists():
            return issues
        
        try:
            result = subprocess.run(
                ["go-licenses", "report", "--template", "{{.Name}} {{.Version}} {{.License}}"],
                capture_output=True, text=True, timeout=60, cwd=repo_path
            )
            
            for line in result.stdout.strip().split("\n"):
                if not line:
                    continue
                parts = line.split(" ", 2)
                if len(parts) >= 3:
                    name, version, license_name = parts
                    risk = self._assess_license_risk(license_name)
                    
                    if risk in ("high", "critical"):
                        issues.append(CodeIssue(
                            file_path="go.mod",
                            line_number=0,
                            column=0,
                            rule_id="LICENSE-RISK",
                            message=f"Go module {name} {version} has {risk} risk license: {license_name}",
                            severity=Severity.HIGH if risk == "high" else Severity.CRITICAL,
                            tool="license-check",
                        ))
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.debug(f"go-licenses scan failed: {e}")
        
        return issues
    
    def _assess_license_risk(self, license_name: str) -> str:
        """Assess license risk level."""
        license_name = license_name.strip().upper()
        
        # Normalize common variations
        license_name = license_name.replace("LICENSE", "").strip()
        license_name = license_name.replace("(", "").replace(")", "")
        
        if license_name in self.HIGH_RISK_LICENSES:
            return "high" if license_name in {"GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "MPL-2.0"} else "critical"
        
        if license_name in self.APPROVED_LICENSES:
            return "low"
        
        # Unknown license
        if license_name in {"UNKNOWN", "CUSTOM", "OTHER", ""}:
            return "medium"
        
        return "low"


class SBOMGenerator(BaseScanner):
    """Generate Software Bill of Materials (SBOM) in SPDX/CycloneDX format."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        """Generate SBOM and check for issues."""
        issues, errors = [], []
        
        sbom_entries = []
        
        # Generate SBOM for each ecosystem
        for generator in [self._generate_python_sbom, self._generate_npm_sbom, self._generate_go_sbom, self._generate_cargo_sbom]:
            try:
                entries = generator(repo_path)
                sbom_entries.extend(entries)
            except Exception as e:
                errors.append(f"{generator.__name__} failed: {e}")
        
        if sbom_entries:
            # Save SBOM to file
            self._save_sbom(repo_path, sbom_entries)
            
            # Check for issues in SBOM
            for entry in sbom_entries:
                if not entry.license:
                    issues.append(CodeIssue(
                        file_path=f"SBOM/{entry.type}",
                        line_number=0,
                        column=0,
                        rule_id="SBOM-MISSING-LICENSE",
                        message=f"Package {entry.name} {entry.version} has no license declared",
                        severity=Severity.MEDIUM,
                        tool="sbom",
                    ))
        
        return ScanResult(issues=issues, errors=errors, scanner_name="sbom")
    
    def _generate_python_sbom(self, repo_path: Path) -> list[SBOMEntry]:
        """Generate SBOM for Python packages."""
        entries = []
        
        try:
            # Use pipdeptree or pip list
            result = subprocess.run(
                ["pip", "list", "--format=json", "--local"],
                capture_output=True, text=True, timeout=30, cwd=repo_path
            )
            
            if result.stdout:
                for pkg in json.loads(result.stdout):
                    entries.append(SBOMEntry(
                        name=pkg["name"],
                        version=pkg["version"],
                        type="pypi",
                        purl=f"pkg:pypi/{pkg['name']}@{pkg['version']}",
                    ))
        except Exception:
            pass
        
        return entries
    
    def _generate_npm_sbom(self, repo_path: Path) -> list[SBOMEntry]:
        """Generate SBOM for npm packages."""
        entries = []
        
        try:
            result = subprocess.run(
                ["npm", "ls", "--json", "--all", "--production"],
                capture_output=True, text=True, timeout=30, cwd=repo_path
            )
            
            if result.stdout:
                data = json.loads(result.stdout)
                self._extract_npm_sbom(data.get("dependencies", {}), entries)
        except Exception:
            pass
        
        return entries
    
    def _extract_npm_sbom(self, deps: dict, entries: list):
        for name, info in deps.items():
            if isinstance(info, dict):
                version = info.get("version", "unknown")
                entries.append(SBOMEntry(
                    name=name,
                    version=version,
                    type="npm",
                    purl=f"pkg:npm/{name}@{version}",
                    license=info.get("license", ""),
                ))
                if "dependencies" in info:
                    self._extract_npm_sbom(info["dependencies"], entries)
    
    def _generate_go_sbom(self, repo_path: Path) -> list[SBOMEntry]:
        """Generate SBOM for Go modules."""
        entries = []
        
        try:
            result = subprocess.run(
                ["go", "list", "-m", "-json", "all"],
                capture_output=True, text=True, timeout=30, cwd=repo_path
            )
            
            for line in result.stdout.strip().split("\n"):
                if not line:
                    continue
                try:
                    mod = json.loads(line)
                    if "Path" in mod and "Version" in mod:
                        entries.append(SBOMEntry(
                            name=mod["Path"],
                            version=mod["Version"],
                            type="go",
                            purl=f"pkg:golang/{mod['Path']}@{mod['Version']}",
                        ))
                except json.JSONDecodeError:
                    continue
        except Exception:
            pass
        
        return entries
    
    def _generate_cargo_sbom(self, repo_path: Path) -> list[SBOMEntry]:
        """Generate SBOM for Rust crates."""
        entries = []
        
        try:
            result = subprocess.run(
                ["cargo", "metadata", "--format-version=1", "--no-deps"],
                capture_output=True, text=True, timeout=30, cwd=repo_path
            )
            
            if result.stdout:
                data = json.loads(result.stdout)
                for pkg in data.get("packages", []):
                    entries.append(SBOMEntry(
                        name=pkg["name"],
                        version=pkg["version"],
                        type="cargo",
                        purl=f"pkg:cargo/{pkg['name']}@{pkg['version']}",
                        license=pkg.get("license", ""),
                    ))
        except Exception:
            pass
        
        return entries
    
    def _save_sbom(self, repo_path: Path, entries: list[SBOMEntry]):
        """Save SBOM in CycloneDX JSON format."""
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "timestamp": "",
                "tools": [{"name": "gh-personal-bug-hunt-ci", "version": "0.1.0"}],
            },
            "components": [],
        }
        
        from datetime import datetime
        sbom["metadata"]["timestamp"] = datetime.utcnow().isoformat() + "Z"
        
        for entry in entries:
            component = {
                "type": "library",
                "name": entry.name,
                "version": entry.version,
                "purl": entry.purl,
            }
            if entry.license:
                component["licenses"] = [{"license": {"name": entry.license}}]
            if entry.hashes:
                component["hashes"] = [{"alg": k.upper(), "content": v} for k, v in entry.hashes.items()]
            sbom["components"].append(component)
        
        sbom_path = repo_path / "sbom.json"
        with open(sbom_path, "w") as f:
            json.dump(sbom, f, indent=2)
        
        logger.info(f"SBOM saved to {sbom_path} with {len(entries)} components")


class ProvenanceScanner(BaseScanner):
    """Check for supply chain provenance (SLSA, Sigstore, attestations)."""
    
    def scan(self, repo_path: Path, patterns: list[str] = None) -> ScanResult:
        issues, errors = [], []
        
        # Check for provenance files
        provenance_files = list(repo_path.rglob("*.provenance")) + \
                          list(repo_path.rglob("*.attestation")) + \
                          list(repo_path.rglob("*.intoto.jsonl")) + \
                          list(repo_path.rglob("*.sigstore"))
        
        if not provenance_files:
            issues.append(CodeIssue(
                file_path=".",
                line_number=0,
                column=0,
                rule_id="PROVENANCE-MISSING",
                message="No supply chain provenance/attestation files found",
                severity=Severity.LOW,
                tool="provenance",
            ))
        
        # Check for SLSA configuration
        slsa_files = list(repo_path.rglob(".slsa*")) + list(repo_path.rglob("slsa*"))
        if not slsa_files:
            issues.append(CodeIssue(
                file_path=".",
                line_number=0,
                column=0,
                rule_id="SLSA-MISSING",
                message="No SLSA configuration found",
                severity=Severity.LOW,
                tool="provenance",
            ))
        
        # Check for Sigstore signing
        sigstore_files = list(repo_path.rglob("*.sig")) + list(repo_path.rglob("*.pem")) + list(repo_path.rglob("cosign*"))
        if not sigstore_files:
            issues.append(CodeIssue(
                file_path=".",
                line_number=0,
                column=0,
                rule_id="SIGSTORE-MISSING",
                message="No Sigstore/cosign signing configuration found",
                severity=Severity.LOW,
                tool="provenance",
            ))
        
        return ScanResult(issues=issues, errors=errors, scanner_name="provenance")