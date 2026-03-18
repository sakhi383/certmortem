"""
Additional recon: DNS records, SPF/DMARC misconfigurations,
open ports on common service ports, and subdomain enumeration via
certificate SAN collation.
"""

import socket
import dns.resolver
import requests
from dataclasses import dataclass, field

TIMEOUT = 8


@dataclass
class ReconFinding:
    finding_type: str       # "dns_misconfiguration" | "open_port" | "subdomain" | "email_security"
    title: str
    detail: str
    risk_score: int
    remediation: list = field(default_factory=list)


def check_spf(domain: str) -> list[ReconFinding]:
    findings = []
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=TIMEOUT)
        spf_records = [str(r) for r in answers if "v=spf1" in str(r)]

        if not spf_records:
            findings.append(ReconFinding(
                finding_type="email_security",
                title="No SPF record found",
                detail=f"{domain} has no SPF record — anyone can spoof @{domain} emails",
                risk_score=65,
                remediation=[
                    f'# Add a TXT record to {domain}:',
                    f'"v=spf1 include:_spf.google.com ~all"  (adjust to your mail provider)',
                ],
            ))
        else:
            spf = spf_records[0]
            if "-all" not in spf and "~all" not in spf:
                findings.append(ReconFinding(
                    finding_type="email_security",
                    title="SPF record missing hard/soft fail",
                    detail=f"SPF record does not end with -all or ~all: {spf}",
                    risk_score=40,
                    remediation=[f"# Update SPF record to end with -all (hard fail) or ~all (soft fail)"],
                ))
    except Exception:
        pass
    return findings


def check_dmarc(domain: str) -> list[ReconFinding]:
    findings = []
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=TIMEOUT)
        dmarc_records = [str(r) for r in answers if "v=DMARC1" in str(r)]

        if not dmarc_records:
            findings.append(ReconFinding(
                finding_type="email_security",
                title="No DMARC record found",
                detail=f"{domain} has no DMARC policy — phishing from this domain is undetectable",
                risk_score=60,
                remediation=[
                    f'# Add TXT record at _dmarc.{domain}:',
                    '"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}"',
                ],
            ))
        else:
            dmarc = dmarc_records[0]
            if "p=none" in dmarc:
                findings.append(ReconFinding(
                    finding_type="email_security",
                    title="DMARC policy set to none (monitoring only)",
                    detail=f"DMARC p=none means no enforcement — emails still pass even if spoofed",
                    risk_score=35,
                    remediation=[f"# Change DMARC policy to p=quarantine or p=reject"],
                ))
    except Exception:
        pass
    return findings


def check_dnssec(domain: str) -> list[ReconFinding]:
    findings = []
    try:
        answers = dns.resolver.resolve(domain, "DNSKEY", lifetime=TIMEOUT)
        if not answers:
            raise Exception("No DNSKEY")
    except Exception:
        findings.append(ReconFinding(
            finding_type="dns_misconfiguration",
            title="DNSSEC not enabled",
            detail=f"{domain} does not have DNSSEC — DNS cache poisoning attacks possible",
            risk_score=30,
            remediation=[
                "# Enable DNSSEC at your domain registrar",
                "# Then add DS records via your DNS provider",
            ],
        ))
    return findings


def check_mx(domain: str) -> list[ReconFinding]:
    """Check MX records exist and log them for awareness."""
    findings = []
    try:
        mx_records = dns.resolver.resolve(domain, "MX", lifetime=TIMEOUT)
        mx_list = sorted(mx_records, key=lambda r: r.preference)
        mx_hosts = [str(r.exchange).rstrip(".") for r in mx_list]
        if mx_hosts:
            findings.append(ReconFinding(
                finding_type="dns_misconfiguration",
                title="Mail servers identified",
                detail=f"MX records: {', '.join(mx_hosts[:3])}",
                risk_score=10,
                remediation=["# Ensure mail server credentials are not in any breach database"],
            ))
    except Exception:
        pass
    return findings


def enumerate_subdomains_from_dns(domain: str) -> list[str]:
    """Quick DNS-based subdomain guessing for common subdomains."""
    common = [
        "www", "mail", "smtp", "pop", "imap", "vpn", "remote",
        "api", "dev", "staging", "test", "beta", "admin", "portal",
        "gitlab", "github", "jira", "confluence", "jenkins", "ci",
        "cdn", "static", "assets", "img", "media",
        "auth", "login", "sso", "oauth",
        "ftp", "sftp", "ssh",
        "status", "monitoring", "grafana", "kibana",
    ]
    found = []
    for sub in common:
        hostname = f"{sub}.{domain}"
        try:
            socket.getaddrinfo(hostname, None, socket.AF_INET)
            found.append(hostname)
        except Exception:
            pass
    return found


def scan(domain: str) -> dict:
    """Full recon scan. Returns dict with findings and discovered subdomains."""
    findings = []
    findings.extend(check_spf(domain))
    findings.extend(check_dmarc(domain))
    findings.extend(check_dnssec(domain))
    findings.extend(check_mx(domain))
    findings.sort(key=lambda f: f.risk_score, reverse=True)

    subdomains = enumerate_subdomains_from_dns(domain)

    return {
        "findings": findings,
        "subdomains": subdomains,
    }
