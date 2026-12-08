"""Idempotent realistic enterprise seed data for AegisAsset AI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.models import Asset, AssetVulnerability, User, Vulnerability
from app.risk_engine import compute_asset_risk_score, compute_finding_ai_priority
from app.security import hash_password, record_audit_log


def seed_database(db: Session) -> None:
    """Populate initial RBAC users, IT assets, CVEs, findings, and genesis audit logs if empty."""
    if db.query(User).count() > 0:
        return

    now = datetime.now(timezone.utc)

    # 1. Seed RBAC Demo Users
    users = [
        User(
            username="admin",
            email="secadmin@aegisasset.local",
            full_name="Alex Mercer (CISO / Admin)",
            password_hash=hash_password("Admin@123!"),
            role="admin",
            is_active=True,
        ),
        User(
            username="analyst",
            email="soc.analyst@aegisasset.local",
            full_name="Priya Nair (Security Analyst)",
            password_hash=hash_password("Analyst@123!"),
            role="analyst",
            is_active=True,
        ),
        User(
            username="viewer",
            email="auditor@aegisasset.local",
            full_name="Sam Chen (Compliance Viewer)",
            password_hash=hash_password("Viewer@123!"),
            role="viewer",
            is_active=True,
        ),
    ]
    db.add_all(users)
    db.flush()

    # 2. Seed Enterprise IT Assets
    asset_specs = [
        {
            "asset_tag": "AST-EDGE-001",
            "hostname": "web-edge-prod-01.corp.internal",
            "ip_address": "198.51.100.14",
            "asset_type": "server",
            "environment": "production",
            "criticality": "critical",
            "os_name": "Ubuntu",
            "os_version": "22.04 LTS",
            "owner_team": "Platform",
            "business_unit": "Core Infrastructure",
            "exposure": "internet_facing",
            "status": "active",
            "software_stack": [
                {"name": "nginx", "version": "1.24.0"},
                {"name": "openssl", "version": "3.0.2"},
                {"name": "openssh-server", "version": "8.9p1"},
            ],
            "tags": ["dmz", "pci-scope", "ingress"],
        },
        {
            "asset_tag": "AST-VPN-002",
            "hostname": "vpn-gw-01.corp.internal",
            "ip_address": "198.51.100.25",
            "asset_type": "network_device",
            "environment": "production",
            "criticality": "critical",
            "os_name": "RHEL",
            "os_version": "9.2",
            "owner_team": "NetSec",
            "business_unit": "Enterprise Security",
            "exposure": "internet_facing",
            "status": "active",
            "software_stack": [
                {"name": "openssh-server", "version": "9.3p1"},
                {"name": "openssl", "version": "3.0.7"},
                {"name": "strongswan", "version": "5.9.8"},
            ],
            "tags": ["remote-access", "zero-trust", "edge"],
        },
        {
            "asset_tag": "AST-API-003",
            "hostname": "api-gateway-prod-01",
            "ip_address": "10.20.14.8",
            "asset_type": "container",
            "environment": "production",
            "criticality": "critical",
            "os_name": "Alpine Linux",
            "os_version": "3.19",
            "owner_team": "Platform",
            "business_unit": "Customer Platform",
            "exposure": "internet_facing",
            "status": "active",
            "software_stack": [
                {"name": "spring-webmvc", "version": "6.0.11"},
                {"name": "log4j-core", "version": "2.14.1"},
                {"name": "curl", "version": "8.4.0"},
            ],
            "tags": ["kubernetes", "eks", "public-api"],
        },
        {
            "asset_tag": "AST-DB-004",
            "hostname": "pg-ledger-primary-01",
            "ip_address": "10.30.2.15",
            "asset_type": "cloud_vm",
            "environment": "production",
            "criticality": "critical",
            "os_name": "Ubuntu",
            "os_version": "22.04 LTS",
            "owner_team": "Data",
            "business_unit": "FinTech Core",
            "exposure": "internal",
            "status": "active",
            "software_stack": [
                {"name": "postgresql", "version": "15.4"},
                {"name": "openssl", "version": "3.0.2"},
            ],
            "tags": ["sox", "pii", "database"],
        },
        {
            "asset_tag": "AST-IDP-005",
            "hostname": "auth-idp-sso-01",
            "ip_address": "10.10.4.20",
            "asset_type": "cloud_vm",
            "environment": "production",
            "criticality": "critical",
            "os_name": "RHEL",
            "os_version": "9.1",
            "owner_team": "Identity",
            "business_unit": "Enterprise Security",
            "exposure": "internet_facing",
            "status": "active",
            "software_stack": [
                {"name": "keycloak", "version": "22.0.1"},
                {"name": "openssl", "version": "3.0.7"},
            ],
            "tags": ["sso", "mfa", "tier-0"],
        },
        {
            "asset_tag": "AST-K8S-006",
            "hostname": "k8s-worker-prod-04",
            "ip_address": "10.20.18.44",
            "asset_type": "server",
            "environment": "production",
            "criticality": "high",
            "os_name": "Ubuntu",
            "os_version": "22.04 LTS",
            "owner_team": "Platform",
            "business_unit": "Core Infrastructure",
            "exposure": "internal",
            "status": "active",
            "software_stack": [
                {"name": "containerd", "version": "1.6.24"},
                {"name": "runc", "version": "1.1.9"},
                {"name": "ingress-nginx", "version": "1.9.3"},
            ],
            "tags": ["kubernetes", "worker-node"],
        },
        {
            "asset_tag": "AST-FIN-007",
            "hostname": "fin-erp-app-01",
            "ip_address": "10.40.8.12",
            "asset_type": "server",
            "environment": "production",
            "criticality": "high",
            "os_name": "Windows Server",
            "os_version": "2022",
            "owner_team": "FinanceIT",
            "business_unit": "Corporate Finance",
            "exposure": "internal",
            "status": "active",
            "software_stack": [
                {"name": "windows-kerberos", "version": "10.0.20348"},
                {"name": "iis", "version": "10.0"},
            ],
            "tags": ["erp", "active-directory", "sox"],
        },
        {
            "asset_tag": "AST-CI-008",
            "hostname": "ci-runner-build-02",
            "ip_address": "10.50.3.71",
            "asset_type": "cloud_vm",
            "environment": "staging",
            "criticality": "high",
            "os_name": "Debian",
            "os_version": "12",
            "owner_team": "DevOps",
            "business_unit": "Engineering",
            "exposure": "internal",
            "status": "active",
            "software_stack": [
                {"name": "xz-utils", "version": "5.6.0"},
                {"name": "openssh-server", "version": "9.2p1"},
                {"name": "curl", "version": "8.4.0"},
            ],
            "tags": ["ci-cd", "build-secrets"],
        },
        {
            "asset_tag": "AST-END-009",
            "hostname": "eng-laptop-112",
            "ip_address": "172.16.42.112",
            "asset_type": "workstation",
            "environment": "development",
            "criticality": "medium",
            "os_name": "Windows 11",
            "os_version": "23H2",
            "owner_team": "IT-Support",
            "business_unit": "Engineering",
            "exposure": "internal",
            "status": "active",
            "software_stack": [
                {"name": "curl", "version": "8.4.0"},
                {"name": "git", "version": "2.42.0"},
            ],
            "tags": ["endpoint", "edr-enrolled"],
        },
        {
            "asset_tag": "AST-STG-010",
            "hostname": "web-staging-02",
            "ip_address": "10.60.12.22",
            "asset_type": "container",
            "environment": "staging",
            "criticality": "medium",
            "os_name": "Ubuntu",
            "os_version": "22.04 LTS",
            "owner_team": "Platform",
            "business_unit": "Customer Platform",
            "exposure": "internet_facing",
            "status": "active",
            "software_stack": [
                {"name": "nginx", "version": "1.24.0"},
                {"name": "spring-webmvc", "version": "6.0.11"},
            ],
            "tags": ["qa", "staging-ingress"],
        },
        {
            "asset_tag": "AST-NAS-011",
            "hostname": "backup-vault-nas-01",
            "ip_address": "10.99.1.10",
            "asset_type": "server",
            "environment": "production",
            "criticality": "critical",
            "os_name": "Ubuntu",
            "os_version": "20.04 LTS",
            "owner_team": "Storage",
            "business_unit": "Core Infrastructure",
            "exposure": "isolated",
            "status": "active",
            "software_stack": [
                {"name": "openssl", "version": "3.0.2"},
                {"name": "postgresql", "version": "15.4"},
            ],
            "tags": ["immutable-backup", "airgapped-vlan"],
        },
        {
            "asset_tag": "AST-SAAS-012",
            "hostname": "analytics-bi-saas",
            "ip_address": "198.51.100.88",
            "asset_type": "saas",
            "environment": "production",
            "criticality": "medium",
            "os_name": "Managed Cloud",
            "os_version": "2026.1",
            "owner_team": "Data",
            "business_unit": "Business Intelligence",
            "exposure": "internet_facing",
            "status": "active",
            "software_stack": [
                {"name": "nginx", "version": "1.25.3"},
            ],
            "tags": ["saas", "sso-integrated"],
        },
    ]

    assets_by_tag = {}
    for spec in asset_specs:
        a = Asset(**spec, last_seen_at=now - timedelta(minutes=12))
        db.add(a)
        assets_by_tag[spec["asset_tag"]] = a
    db.flush()

    # 3. Seed Realistic CVEs
    vuln_specs = [
        {
            "cve_id": "CVE-2024-6387",
            "title": "OpenSSH Server regreSSHion Remote Code Execution",
            "description": "Signal handler race condition in OpenSSH sshd allows unauthenticated remote code execution as root on glibc-based Linux systems.",
            "severity": "critical",
            "cvss_score": 9.8,
            "epss_score": 0.91,
            "is_kev": True,
            "exploit_available": True,
            "affected_package": "openssh-server",
            "fixed_version": "9.8p1",
            "remediation_summary": "Upgrade openssh-server to >= 9.8p1 or set LoginGraceTime=0 as immediate temporary mitigation.",
            "published_at": now - timedelta(days=90),
        },
        {
            "cve_id": "CVE-2021-44228",
            "title": "Apache Log4j2 JNDI Remote Code Execution (Log4Shell)",
            "description": "Improper input validation in JNDI lookup features allows arbitrary code execution via crafted log messages.",
            "severity": "critical",
            "cvss_score": 10.0,
            "epss_score": 0.97,
            "is_kev": True,
            "exploit_available": True,
            "affected_package": "log4j-core",
            "fixed_version": "2.17.1",
            "remediation_summary": "Upgrade log4j-core to >= 2.17.1 and remove JndiLookup class from classpath.",
            "published_at": now - timedelta(days=400),
        },
        {
            "cve_id": "CVE-2024-3094",
            "title": "XZ Utils / liblzma Supply Chain Backdoor",
            "description": "Malicious obfuscated object code injected into upstream xz-utils tarballs affecting sshd authentication.",
            "severity": "critical",
            "cvss_score": 10.0,
            "epss_score": 0.84,
            "is_kev": True,
            "exploit_available": True,
            "affected_package": "xz-utils",
            "fixed_version": "5.6.1-revert",
            "remediation_summary": "Immediately downgrade/replace xz-utils to clean 5.4.x or verified 5.6.2+ build and rotate runner credentials.",
            "published_at": now - timedelta(days=120),
        },
        {
            "cve_id": "CVE-2024-21626",
            "title": "runc Container Escape via Internal File Descriptor Leak",
            "description": "Leaked file descriptor in runc allows container breakout to host filesystem during exec/build.",
            "severity": "high",
            "cvss_score": 8.6,
            "epss_score": 0.72,
            "is_kev": True,
            "exploit_available": True,
            "affected_package": "runc",
            "fixed_version": "1.1.12",
            "remediation_summary": "Upgrade runc to >= 1.1.12 and containerd on all Kubernetes worker nodes.",
            "published_at": now - timedelta(days=150),
        },
        {
            "cve_id": "CVE-2023-44487",
            "title": "HTTP/2 Rapid Reset Denial of Service",
            "description": "Stream cancellation abuse in HTTP/2 implementations enables high-amplification DoS attacks against ingress proxies.",
            "severity": "high",
            "cvss_score": 7.5,
            "epss_score": 0.88,
            "is_kev": True,
            "exploit_available": True,
            "affected_package": "nginx",
            "fixed_version": "1.25.3",
            "remediation_summary": "Upgrade nginx to >= 1.25.3 and enforce keepalive_requests and HTTP/2 stream rate limits.",
            "published_at": now - timedelta(days=200),
        },
        {
            "cve_id": "CVE-2024-0727",
            "title": "OpenSSL PKCS12 Decoding Null Pointer Dereference",
            "description": "Processing maliciously crafted PKCS12 files triggers application crash and service disruption.",
            "severity": "medium",
            "cvss_score": 5.5,
            "epss_score": 0.19,
            "is_kev": False,
            "exploit_available": False,
            "affected_package": "openssl",
            "fixed_version": "3.0.13",
            "remediation_summary": "Patch OpenSSL to >= 3.0.13 via OS package manager and restart dependent daemons.",
            "published_at": now - timedelta(days=110),
        },
        {
            "cve_id": "CVE-2023-5869",
            "title": "PostgreSQL Array Modification Integer Overflow",
            "description": "Authenticated user can execute arbitrary code via buffer overflow during array subscript modification.",
            "severity": "high",
            "cvss_score": 8.8,
            "epss_score": 0.42,
            "is_kev": False,
            "exploit_available": True,
            "affected_package": "postgresql",
            "fixed_version": "15.5",
            "remediation_summary": "Upgrade PostgreSQL minor release to >= 15.5 during scheduled DB failover window.",
            "published_at": now - timedelta(days=180),
        },
        {
            "cve_id": "CVE-2024-22243",
            "title": "Spring Framework UriComponentsBuilder Open Redirect / SSRF",
            "description": "Improper URL validation in UriComponentsBuilder enables SSRF or open redirect attacks.",
            "severity": "high",
            "cvss_score": 8.1,
            "epss_score": 0.61,
            "is_kev": False,
            "exploit_available": True,
            "affected_package": "spring-webmvc",
            "fixed_version": "6.1.4",
            "remediation_summary": "Upgrade spring-webmvc dependency to >= 6.1.4 and enforce strict host allowlisting.",
            "published_at": now - timedelta(days=95),
        },
        {
            "cve_id": "CVE-2023-38545",
            "title": "curl SOCKS5 Heap Buffer Overflow",
            "description": "Heap-based buffer overflow during SOCKS5 proxy hostname resolution in libcurl/curl.",
            "severity": "critical",
            "cvss_score": 9.8,
            "epss_score": 0.78,
            "is_kev": False,
            "exploit_available": True,
            "affected_package": "curl",
            "fixed_version": "8.4.0-r1",
            "remediation_summary": "Update curl/libcurl to patched vendor release >= 8.4.0-r1 / 8.5.0.",
            "published_at": now - timedelta(days=210),
        },
        {
            "cve_id": "CVE-2024-21351",
            "title": "Windows Kerberos Security Feature Bypass",
            "description": "Cryptographic validation flaw in Windows Kerberos allows elevation of privilege across domain boundaries.",
            "severity": "high",
            "cvss_score": 7.6,
            "epss_score": 0.54,
            "is_kev": True,
            "exploit_available": False,
            "affected_package": "windows-kerberos",
            "fixed_version": "10.0.20348.2322",
            "remediation_summary": "Apply Microsoft Monthly Cumulative Security Update >= build 10.0.20348.2322.",
            "published_at": now - timedelta(days=80),
        },
        {
            "cve_id": "CVE-2023-48795",
            "title": "OpenSSH Terrapin Prefix Truncation Attack",
            "description": "MitM prefix truncation weakness in SSH handshake allows extension negotiation downgrade.",
            "severity": "medium",
            "cvss_score": 5.9,
            "epss_score": 0.31,
            "is_kev": False,
            "exploit_available": True,
            "affected_package": "openssh-server",
            "fixed_version": "9.6p1",
            "remediation_summary": "Upgrade OpenSSH to >= 9.6p1 supporting strict key-exchange extension and disable ChaCha20-Poly1305/CBC-EtM.",
            "published_at": now - timedelta(days=175),
        },
    ]

    vulns_by_cve = {}
    for spec in vuln_specs:
        v = Vulnerability(**spec)
        db.add(v)
        vulns_by_cve[spec["cve_id"]] = v
    db.flush()

    # 4. Seed Asset-Vulnerability Findings with varied statuses and SLAs
    finding_links = [
        ("AST-EDGE-001", "CVE-2024-6387", "open", -2, "sre-oncall", "Exposed SSH management port on edge DMZ."),
        ("AST-EDGE-001", "CVE-2023-44487", "in_progress", 3, "platform-team", "HTTP/2 rate limiting applied; nginx upgrade scheduled."),
        ("AST-EDGE-001", "CVE-2024-0727", "open", 14, "platform-team", ""),
        ("AST-VPN-002", "CVE-2024-6387", "open", -1, "netsec-lead", "Urgent KEV patch window pending tonight."),
        ("AST-VPN-002", "CVE-2023-48795", "mitigated", 10, "netsec-lead", "Strict cipher policy enforced."),
        ("AST-VPN-002", "CVE-2024-0727", "open", 20, "netsec-lead", ""),
        ("AST-API-003", "CVE-2021-44228", "open", -4, "appsec-team", "Legacy reporting sidecar still bundling log4j 2.14.1."),
        ("AST-API-003", "CVE-2024-22243", "in_progress", 5, "appsec-team", "PR opened for Spring Boot 3.2.3 bump."),
        ("AST-API-003", "CVE-2023-38545", "open", 4, "platform-team", ""),
        ("AST-DB-004", "CVE-2023-5869", "in_progress", 6, "dba-team", "Staging upgrade validated; prod maintenance Sunday."),
        ("AST-DB-004", "CVE-2024-0727", "open", 18, "dba-team", ""),
        ("AST-IDP-005", "CVE-2024-0727", "open", 12, "iam-team", ""),
        ("AST-K8S-006", "CVE-2024-21626", "open", 1, "platform-team", "Node pool rolling AMI upgrade queued."),
        ("AST-FIN-007", "CVE-2024-21351", "open", -3, "win-ops", "Finance ERP reboot approval awaited."),
        ("AST-CI-008", "CVE-2024-3094", "open", -5, "devops-sec", "Runner image flagged by SBOM scanner; isolate & rebuild."),
        ("AST-CI-008", "CVE-2024-6387", "in_progress", 2, "devops-sec", ""),
        ("AST-CI-008", "CVE-2023-38545", "resolved", 10, "devops-sec", "Patched curl in runner base image."),
        ("AST-END-009", "CVE-2023-38545", "open", 9, "it-support", ""),
        ("AST-STG-010", "CVE-2023-44487", "open", 7, "platform-team", ""),
        ("AST-STG-010", "CVE-2024-22243", "resolved", 14, "appsec-team", "Updated in staging pipeline."),
        ("AST-NAS-011", "CVE-2023-5869", "mitigated", 15, "storage-team", "Isolated VLAN + strict pg_hba allowlist."),
        ("AST-NAS-011", "CVE-2024-0727", "accepted_risk", 30, "storage-team", "No untrusted PKCS12 ingestion on backup vault."),
        ("AST-SAAS-012", "CVE-2023-44487", "resolved", 10, "vendor-sec", "Vendor confirmed HTTP/2 patch."),
    ]

    for tag, cve, status_val, due_offset_days, assignee, note in finding_links:
        asset = assets_by_tag[tag]
        vuln = vulns_by_cve[cve]
        score, reason = compute_finding_ai_priority(asset, vuln)
        finding = AssetVulnerability(
            asset_id=asset.id,
            vulnerability_id=vuln.id,
            status=status_val,
            detected_at=now - timedelta(days=14),
            due_date=now + timedelta(days=due_offset_days),
            assigned_to=assignee,
            ai_priority_score=score,
            ai_priority_reason=reason,
            notes=note,
        )
        db.add(finding)
    db.flush()

    for asset in assets_by_tag.values():
        findings = db.query(AssetVulnerability).filter(AssetVulnerability.asset_id == asset.id).all()
        asset.risk_score = compute_asset_risk_score(asset, findings)

    # 5. Genesis Tamper-Evident Audit Entries
    record_audit_log(
        db,
        actor_username="system",
        actor_role="admin",
        action="SYSTEM_INITIALIZED",
        resource_type="platform",
        resource_id="aegis-asset-ai",
        details={"assets_seeded": len(assets_by_tag), "cves_seeded": len(vulns_by_cve), "findings_seeded": len(finding_links)},
        ip_address="127.0.0.1",
        commit=False,
    )
    record_audit_log(
        db,
        actor_username="system",
        actor_role="admin",
        action="VULNERABILITY_BASELINE_SCANNED",
        resource_type="scan",
        resource_id="initial-baseline",
        details={"engine": "AI-Risk-v1", "kev_catalog_synced": True},
        ip_address="127.0.0.1",
        commit=False,
    )
    db.commit()
