"""
GitHub public repository secret scanner — v0.3

Two distinct scan types:
  1. SecretFinding      — API keys, tokens, credentials in public code
  2. PrivateKeyFinding  — exposed TLS/SSH private keys (always CRITICAL)
  3. ShadowSubdomainFinding — SANs from CT logs with no DNS record (takeover risk)
"""

import re
import os
import socket
import requests
from dataclasses import dataclass, field
from typing import Optional

GITHUB_SEARCH_URL = "https://api.github.com/search/code"
TIMEOUT = 15

SECRET_PATTERNS = [
    {"name": "AWS Access Key",            "pattern": r"AKIA[0-9A-Z]{16}",                                          "severity": "critical",
     "remediation": ["aws iam update-access-key --access-key-id {secret} --status Inactive", "aws iam delete-access-key --access-key-id {secret}"]},
    {"name": "AWS Secret Key",            "pattern": r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]",  "severity": "critical",
     "remediation": ["# Rotate AWS secret key via IAM console or CLI"]},
    {"name": "GitHub PAT",                "pattern": r"ghp_[0-9a-zA-Z]{36}",                                       "severity": "high",
     "remediation": ["gh auth logout", "# Revoke at: https://github.com/settings/tokens"]},
    {"name": "GitHub OAuth Token",        "pattern": r"gho_[0-9a-zA-Z]{36}",                                       "severity": "high",
     "remediation": ["# Revoke at: https://github.com/settings/applications"]},
    {"name": "GitHub Actions Token",      "pattern": r"ghs_[0-9a-zA-Z]{36}",                                       "severity": "medium",
     "remediation": ["# GitHub Actions tokens expire automatically; audit workflow permissions"]},
    {"name": "Slack Bot Token",           "pattern": r"xoxb-[0-9]{11}-[0-9]{11}-[0-9a-zA-Z]{24}",                "severity": "high",
     "remediation": ["# Revoke at: https://api.slack.com/apps"]},
    {"name": "Slack Webhook",             "pattern": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9]+/B[a-zA-Z0-9]+/[a-zA-Z0-9]+", "severity": "medium",
     "remediation": ["# Regenerate at: https://api.slack.com/apps"]},
    {"name": "Google API Key",            "pattern": r"AIza[0-9A-Za-z\-_]{35}",                                   "severity": "high",
     "remediation": ["# Delete at: https://console.cloud.google.com/apis/credentials"]},
    {"name": "Stripe Secret (live)",      "pattern": r"sk_live_[0-9a-zA-Z]{24,}",                                 "severity": "critical",
     "remediation": ["# Revoke immediately: https://dashboard.stripe.com/apikeys"]},
    {"name": "Stripe Secret (test)",      "pattern": r"sk_test_[0-9a-zA-Z]{24,}",                                 "severity": "medium",
     "remediation": ["# Rotate at: https://dashboard.stripe.com/apikeys"]},
    {"name": "Stripe Publishable Key",    "pattern": r"pk_(live|test)_[0-9a-zA-Z]{24,}",                         "severity": "low",
     "remediation": ["# Rotate at: https://dashboard.stripe.com/apikeys"]},
    {"name": "SendGrid API Key",          "pattern": r"SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}",             "severity": "high",
     "remediation": ["# Delete at: https://app.sendgrid.com/settings/api_keys"]},
    {"name": "Twilio API Key",            "pattern": r"SK[a-fA-F0-9]{32}",                                        "severity": "high",
     "remediation": ["# Revoke at: https://console.twilio.com/us1/account/keys-credentials/api-keys"]},
    {"name": "Generic high-entropy secret", "pattern": r"(?i)(secret|password|passwd|api_key|apikey|access_token)['\"\s:=]+['\"][a-zA-Z0-9+/=_\-]{20,}['\"]", "severity": "medium",
     "remediation": ["# Rotate this credential in the affected service"]},
]

PRIVATE_KEY_PATTERNS = [
    r"-----BEGIN RSA PRIVATE KEY-----",
    r"-----BEGIN EC PRIVATE KEY-----",
    r"-----BEGIN PRIVATE KEY-----",
    r"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    r"-----BEGIN OPENSSH PRIVATE KEY-----",
    r"-----BEGIN DSA PRIVATE KEY-----",
]
PRIVATE_KEY_REGEX = re.compile("|".join(PRIVATE_KEY_PATTERNS))


@dataclass
class SecretFinding:
    secret_type: str
    severity: str
    raw_value: str
    source_url: str
    repo: str
    file_path: str
    commit_sha: str
    risk_score: int
    remediation: list = field(default_factory=list)


@dataclass
class PrivateKeyFinding:
    key_type: str
    source_url: str
    repo: str
    file_path: str
    commit_sha: str
    domain_context: str
    key_preview: str
    severity: str = "critical"
    risk_score: int = 95
    remediation: list = field(default_factory=list)


@dataclass
class ShadowSubdomainFinding:
    subdomain: str
    parent_domain: str
    cert_serial: str
    cert_issuer: str
    cert_expires: str
    severity: str = "medium"
    risk_score: int = 55
    remediation: list = field(default_factory=list)


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return value[:8] + "..." + ("*" * min(8, len(value) - 8))

def _severity_score(severity: str) -> int:
    return {"critical": 90, "high": 70, "medium": 45, "low": 20}.get(severity, 30)

def _get_headers(token: Optional[str] = None) -> dict:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = token or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers

def _fetch_content(url: str, headers: dict) -> str:
    try:
        r = requests.get(url, headers={**headers, "Accept": "application/vnd.github.raw"}, timeout=10)
        return r.text if r.status_code == 200 else ""
    except Exception:
        return ""

def _key_type(header: str) -> str:
    if "RSA"       in header: return "RSA"
    if "EC "       in header: return "EC"
    if "OPENSSH"   in header: return "OpenSSH"
    if "DSA"       in header: return "DSA"
    if "ENCRYPTED" in header: return "PKCS8-Encrypted"
    return "PKCS8"

def _resolves(hostname: str) -> bool:
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except Exception:
        return False


def search_secrets(domain: str, github_token: Optional[str] = None) -> list[SecretFinding]:
    findings = []
    headers = _get_headers(github_token)
    org = domain.split(".")[0]
    queries = [
        f'"{domain}" password OR secret OR api_key OR token',
        f'"{org}" AKIA OR ghp_ OR sk_live OR SG.',
    ]
    seen_urls: set[str] = set()
    for query in queries:
        try:
            resp = requests.get(GITHUB_SEARCH_URL, params={"q": query, "per_page": 30}, headers=headers, timeout=TIMEOUT)
            if resp.status_code == 403: break
            if resp.status_code != 200: continue
            for item in resp.json().get("items", []):
                file_url = item.get("html_url", "")
                if file_url in seen_urls: continue
                seen_urls.add(file_url)
                repo = item.get("repository", {}).get("full_name", "unknown")
                path = item.get("path", "")
                sha  = item.get("sha", "")
                content = _fetch_content(item.get("url", ""), headers)
                for pat in SECRET_PATTERNS:
                    for match in re.findall(pat["pattern"], content):
                        raw = match if isinstance(match, str) else match[0]
                        findings.append(SecretFinding(
                            secret_type=pat["name"], severity=pat["severity"],
                            raw_value=_redact(raw), source_url=file_url, repo=repo,
                            file_path=path, commit_sha=sha[:8] if sha else "unknown",
                            risk_score=_severity_score(pat["severity"]),
                            remediation=[r.replace("{secret}", _redact(raw)) for r in pat["remediation"]],
                        ))
        except Exception:
            continue
    seen: set[tuple] = set()
    unique = []
    for f in findings:
        k = (f.secret_type, f.raw_value, f.repo)
        if k not in seen:
            seen.add(k)
            unique.append(f)
    return sorted(unique, key=lambda f: f.risk_score, reverse=True)


def search_private_keys(domain: str, github_token: Optional[str] = None) -> list[PrivateKeyFinding]:
    """Search GitHub for exposed private keys linked to the domain. Always CRITICAL."""
    findings = []
    headers = _get_headers(github_token)
    org = domain.split(".")[0]
    queries = [
        f'"{domain}" "BEGIN PRIVATE KEY"',
        f'"{domain}" "BEGIN RSA PRIVATE KEY"',
        f'"{domain}" "BEGIN OPENSSH PRIVATE KEY"',
        f'"{org}" "BEGIN RSA PRIVATE KEY" filename:*.pem OR filename:*.key',
        f'"{org}" "BEGIN PRIVATE KEY" filename:*.pem OR filename:*.key',
        f'"{org}" "BEGIN OPENSSH PRIVATE KEY" filename:id_rsa OR filename:id_ecdsa',
    ]
    seen_urls: set[str] = set()
    for query in queries:
        try:
            resp = requests.get(GITHUB_SEARCH_URL, params={"q": query, "per_page": 20}, headers=headers, timeout=TIMEOUT)
            if resp.status_code == 403: break
            if resp.status_code != 200: continue
            for item in resp.json().get("items", []):
                file_url = item.get("html_url", "")
                if file_url in seen_urls: continue
                seen_urls.add(file_url)
                repo = item.get("repository", {}).get("full_name", "unknown")
                path = item.get("path", "")
                sha  = item.get("sha", "")
                content = _fetch_content(item.get("url", ""), headers)
                for m in PRIVATE_KEY_REGEX.finditer(content):
                    header = m.group(0)
                    context_start = max(0, m.start() - 500)
                    context_end   = min(len(content), m.end() + 200)
                    context = content[context_start:context_end]
                    domain_ctx = domain if domain.lower() in context.lower() else (org if org.lower() in context.lower() else "")
                    if not domain_ctx: continue
                    findings.append(PrivateKeyFinding(
                        key_type=_key_type(header), source_url=file_url, repo=repo,
                        file_path=path, commit_sha=sha[:8] if sha else "unknown",
                        domain_context=domain_ctx, key_preview=header,
                        remediation=[
                            f"# CRITICAL: {_key_type(header)} private key exposed in public repo",
                            f"# Repo: {repo}   File: {path}",
                            f"# Immediately revoke ALL certificates that used this key",
                            f"# Generate a new key: openssl genrsa -out new_key.pem 4096",
                            f"# Reissue cert with new key via your CA",
                            f"# Remove from git history: git filter-repo --path {path} --invert-paths",
                            f"# Rotate any SSH authorized_keys that trusted this key",
                        ],
                    ))
        except Exception:
            continue
    seen_keys: set[tuple] = set()
    unique = []
    for f in findings:
        k = (f.repo, f.file_path, f.key_type)
        if k not in seen_keys:
            seen_keys.add(k)
            unique.append(f)
    return unique


def find_shadow_subdomains(domain: str, ct_certs: list[dict]) -> list[ShadowSubdomainFinding]:
    """
    Check SANs from CT certs against live DNS.
    A valid cert SAN with no DNS record = subdomain takeover candidate.
    """
    findings = []
    seen_subs: set[str] = set()
    for cert in ct_certs:
        if cert.get("is_expired") or cert.get("deployment_status") == "expired":
            continue
        serial  = cert.get("serial", "")
        issuer  = cert.get("issuer", "")
        expires = cert.get("not_after", "")
        for san in cert.get("san_domains", []):
            if san.startswith("*.") or san == domain or san in seen_subs:
                continue
            if not san.endswith(f".{domain}"):
                continue
            seen_subs.add(san)
            if not _resolves(san):
                findings.append(ShadowSubdomainFinding(
                    subdomain=san, parent_domain=domain,
                    cert_serial=serial, cert_issuer=issuer, cert_expires=expires,
                    remediation=[
                        f"# Shadow subdomain: {san} — valid cert but no DNS record",
                        f"# Subdomain takeover risk: attacker could claim this on shared hosting",
                        f"# Fix option A: add DNS record pointing to a safe IP (e.g. A 0.0.0.0)",
                        f"# Fix option B: request CA revoke cert serial {serial}",
                        f"# Verify: dig {san}",
                    ],
                ))
    return findings


def scan(domain: str, github_token: Optional[str] = None, ct_certs: Optional[list[dict]] = None) -> dict:
    """Full GitHub scan. Returns dict with secrets, private_keys, shadow_subdomains."""
    return {
        "secrets":            search_secrets(domain, github_token),
        "private_keys":       search_private_keys(domain, github_token),
        "shadow_subdomains":  find_shadow_subdomains(domain, ct_certs or []),
    }
