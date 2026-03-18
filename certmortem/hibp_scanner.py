"""
HaveIBeenPwned and paste site scanner.
Checks domain email addresses against HIBP breach database.
Also searches for domain-related paste exposures.
"""

import requests
import time
from dataclasses import dataclass, field
from typing import Optional

HIBP_BREACHES_URL = "https://haveibeenpwned.com/api/v3/breacheddomain/{domain}"
HIBP_PASTES_URL = "https://haveibeenpwned.com/api/v3/pasteaccount/{account}"
TIMEOUT = 15


@dataclass
class BreachFinding:
    breach_name: str
    breach_date: str
    domain: str
    data_classes: list           # types of data exposed: passwords, emails, etc.
    is_verified: bool
    is_sensitive: bool
    pwn_count: int               # number of accounts affected
    has_passwords: bool          # passwords in the breach = highest risk
    risk_score: int
    remediation: list = field(default_factory=list)


@dataclass
class PasteFinding:
    paste_source: str            # Pastebin, GitHub Gist, etc.
    paste_id: str
    paste_date: str
    email_count: int
    domain: str
    risk_score: int
    remediation: list = field(default_factory=list)


def _get_headers(api_key: Optional[str] = None) -> dict:
    headers = {
        "User-Agent": "CertMortem-SecurityTool/0.1",
        "hibp-api-key": api_key or "",
    }
    return headers


def check_domain_breaches(domain: str, hibp_api_key: Optional[str] = None) -> list[BreachFinding]:
    """
    Query HIBP for all breaches affecting a domain.
    Note: HIBP domain search requires a paid API key.
    Falls back to public breach list and filters by domain.
    """
    findings = []

    # Try domain-specific API first (requires paid key)
    if hibp_api_key:
        try:
            resp = requests.get(
                HIBP_BREACHES_URL.format(domain=domain),
                headers=_get_headers(hibp_api_key),
                timeout=TIMEOUT,
            )
            if resp.status_code == 200:
                for breach in resp.json():
                    findings.append(_parse_breach(breach, domain))
                return sorted(findings, key=lambda f: f.risk_score, reverse=True)
        except Exception:
            pass

    # Public fallback: fetch all breaches and filter
    try:
        resp = requests.get(
            "https://haveibeenpwned.com/api/v3/breaches",
            headers={"User-Agent": "CertMortem-SecurityTool/0.1"},
            timeout=TIMEOUT,
        )
        if resp.status_code == 200:
            all_breaches = resp.json()
            # Filter breaches that specifically affected the domain
            for breach in all_breaches:
                breach_domain = breach.get("Domain", "").lower()
                if breach_domain and domain.lower() in breach_domain:
                    findings.append(_parse_breach(breach, domain))
    except Exception:
        pass

    return sorted(findings, key=lambda f: f.risk_score, reverse=True)


def _parse_breach(breach: dict, domain: str) -> BreachFinding:
    data_classes = breach.get("DataClasses", [])
    has_passwords = any("password" in dc.lower() for dc in data_classes)
    is_verified = breach.get("IsVerified", False)
    is_sensitive = breach.get("IsSensitive", False)
    pwn_count = breach.get("PwnCount", 0)

    # Risk scoring
    risk = 0
    if has_passwords:
        risk += 60
    if is_verified:
        risk += 20
    if is_sensitive:
        risk += 15
    if pwn_count > 100000:
        risk += 5

    name = breach.get("Name", "Unknown")
    date = breach.get("BreachDate", "unknown")

    remediation = []
    if has_passwords:
        remediation.append(f"# URGENT: Force password reset for all @{domain} accounts")
        remediation.append(f"# Invalidate all active sessions for affected users")
        remediation.append(f"# Enable MFA enforcement if not already active")
    if "API keys" in data_classes or "Auth tokens" in data_classes:
        remediation.append(f"# Rotate all API keys and OAuth tokens for {domain}")
    remediation.append(f"# Review breach details at: https://haveibeenpwned.com/PwnedWebsites#{name}")

    return BreachFinding(
        breach_name=name,
        breach_date=date,
        domain=domain,
        data_classes=data_classes,
        is_verified=is_verified,
        is_sensitive=is_sensitive,
        pwn_count=pwn_count,
        has_passwords=has_passwords,
        risk_score=risk,
        remediation=remediation,
    )


def check_email_pastes(
    email: str,
    domain: str,
    hibp_api_key: Optional[str] = None,
) -> list[PasteFinding]:
    """Check HIBP paste database for a specific email address (requires paid API key)."""
    if not hibp_api_key:
        return []

    findings = []
    try:
        resp = requests.get(
            HIBP_PASTES_URL.format(account=email),
            headers=_get_headers(hibp_api_key),
            timeout=TIMEOUT,
        )
        if resp.status_code == 200:
            for paste in resp.json():
                findings.append(PasteFinding(
                    paste_source=paste.get("Source", "Unknown"),
                    paste_id=paste.get("Id", ""),
                    paste_date=paste.get("Date", "unknown"),
                    email_count=paste.get("EmailCount", 0),
                    domain=domain,
                    risk_score=55,
                    remediation=[
                        f"# Credential for {email} found in paste — force password reset immediately",
                        f"# Invalidate all sessions for this account",
                    ],
                ))
        time.sleep(1.5)  # HIBP rate limit: 1 request per 1.5s
    except Exception:
        pass

    return findings


def scan(domain: str, hibp_api_key: Optional[str] = None) -> dict:
    """Full HIBP scan. Returns dict with 'breaches' and 'pastes' keys."""
    breaches = check_domain_breaches(domain, hibp_api_key)
    return {
        "breaches": breaches,
        "pastes": [],  # Paste lookup requires specific emails; see check_email_pastes()
    }
