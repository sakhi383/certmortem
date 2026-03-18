"""
Report generator for CertMortem.
Produces both a human-readable terminal report and a structured JSON export.
"""

import json
import datetime
from dataclasses import asdict
from typing import Optional
from pathlib import Path


SEVERITY_COLORS = {
    "critical": "\033[91m",   # bright red
    "high":     "\033[33m",   # yellow
    "medium":   "\033[93m",   # light yellow
    "low":      "\033[36m",   # cyan
    "info":     "\033[37m",   # white
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[92m"
RED = "\033[91m"


def _color(text: str, color: str) -> str:
    return f"{color}{text}{RESET}"


def _severity_label(score: int) -> str:
    """Convert numeric risk score to colored severity label."""
    if score >= 80:   return _color("CRITICAL", SEVERITY_COLORS["critical"])
    elif score >= 60: return _color("HIGH    ", SEVERITY_COLORS["high"])
    elif score >= 40: return _color("MEDIUM  ", SEVERITY_COLORS["medium"])
    elif score >= 20: return _color("LOW     ", SEVERITY_COLORS["low"])
    else:             return _color("INFO    ", SEVERITY_COLORS["info"])


def _severity_from_score(score: int) -> str:
    if score >= 80:   return "critical"
    elif score >= 60: return "high"
    elif score >= 40: return "medium"
    elif score >= 20: return "low"
    else:             return "info"


def _deployment_label(status: str, severity: str = "info") -> str:
    """
    Deployment status label. Color now comes from the cert's severity,
    not blindly from the deployment status. A healthy active cert is
    green/dim, not red.
    """
    status_text = {
        "active-on-server":   "ACTIVE ON SERVER  ",
        "valid-not-deployed": "VALID NOT DEPLOYED",
        "revoked":            "REVOKED           ",
        "expired":            "EXPIRED           ",
    }.get(status, status.upper())

    color = SEVERITY_COLORS.get(severity, DIM)
    if severity == "info":
        color = GREEN    # healthy active cert — green is correct
    return _color(status_text, color)


def generate_terminal_report(results: dict, domain: str) -> str:
    lines = []
    now = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    lines.append("")
    lines.append(_color("  ██████╗███████╗██████╗ ████████╗███╗   ███╗ ██████╗ ██████╗ ████████╗███████╗███╗   ███╗", "\033[91m"))
    lines.append(_color(" ██╔════╝██╔════╝██╔══██╗╚══██╔══╝████╗ ████║██╔═══██╗██╔══██╗╚══██╔══╝██╔════╝████╗ ████║", "\033[91m"))
    lines.append(_color(" ██║     █████╗  ██████╔╝   ██║   ██╔████╔██║██║   ██║██████╔╝   ██║   █████╗  ██╔████╔██║", "\033[91m"))
    lines.append(_color(" ██║     ██╔══╝  ██╔══██╗   ██║   ██║╚██╔╝██║██║   ██║██╔══██╗   ██║   ██╔══╝  ██║╚██╔╝██║", "\033[91m"))
    lines.append(_color(" ╚██████╗███████╗██║  ██║   ██║   ██║ ╚═╝ ██║╚██████╔╝██║  ██║   ██║   ███████╗██║ ╚═╝ ██║", "\033[91m"))
    lines.append(_color("  ╚═════╝╚══════╝╚═╝  ╚═╝   ╚═╝   ╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚═╝     ╚═╝", "\033[91m"))
    lines.append("")
    lines.append(_color("  Post-Breach Certificate & Secret Forensics  v0.2", DIM))
    lines.append("")
    lines.append(_divider("═"))
    lines.append(f"  Target Domain : {_color(domain, BOLD)}")
    lines.append(f"  Scan Time     : {now}")
    lines.append(_divider("═"))

    cert_findings    = results.get("certificates", [])
    secret_findings  = results.get("secrets", [])
    private_keys     = results.get("private_keys", [])
    shadow_subs      = results.get("shadow_subdomains", [])
    breach_findings  = results.get("breaches", [])
    recon_findings   = results.get("recon", {}).get("findings", [])
    subdomains       = results.get("recon", {}).get("subdomains", [])

    deployed_certs      = [c for c in cert_findings if c.get("deployment_status") == "active-on-server"]
    valid_not_dep_certs = [c for c in cert_findings if c.get("deployment_status") == "valid-not-deployed"]
    problem_certs       = [c for c in deployed_certs if c.get("severity") not in ("info", "low")]
    critical_secrets    = [s for s in secret_findings if s.get("severity") in ("critical", "high")]
    password_breaches   = [b for b in breach_findings if b.get("has_passwords")]

    lines.append("")
    lines.append(f"  {BOLD}BLAST RADIUS SUMMARY{RESET}")
    lines.append(_divider())
    lines.append(f"  Certificates in CT logs      : {len(cert_findings)}")
    lines.append(f"  Active on server (verified)  : {len(deployed_certs)}  ({len(problem_certs)} with issues)")
    lines.append(f"  Valid but not deployed        : {len(valid_not_dep_certs)}")
    lines.append(f"  Private keys exposed          : {_color(str(len(private_keys)), RED if private_keys else GREEN)}")
    lines.append(f"  Shadow subdomains (takeover)  : {_color(str(len(shadow_subs)), '\033[33m' if shadow_subs else GREEN)}")
    lines.append(f"  Secrets in public code        : {_color(str(len(secret_findings)), RED if secret_findings else GREEN)}")
    lines.append(f"  Critical/high secrets         : {_color(str(len(critical_secrets)), RED if critical_secrets else GREEN)}")
    lines.append(f"  Known data breaches           : {_color(str(len(breach_findings)), RED if breach_findings else GREEN)}")
    lines.append(f"  Breaches with passwords       : {_color(str(len(password_breaches)), RED if password_breaches else GREEN)}")
    lines.append(f"  Subdomains discovered         : {len(subdomains)}")
    lines.append("")

    total_risk = (
        len(private_keys)      * 40 +
        len(problem_certs)     * 25 +
        len(critical_secrets)  * 20 +
        len(password_breaches) * 25 +
        len(shadow_subs)       * 10
    )
    if total_risk >= 60:
        risk_label = _color("CRITICAL — Immediate action required", SEVERITY_COLORS["critical"])
    elif total_risk >= 30:
        risk_label = _color("HIGH — Action required within 24h", SEVERITY_COLORS["high"])
    elif total_risk >= 10:
        risk_label = _color("MEDIUM — Review findings this week", SEVERITY_COLORS["medium"])
    else:
        risk_label = _color("LOW — No critical issues found", SEVERITY_COLORS["low"])
    lines.append(f"  Overall Risk   : {BOLD}{risk_label}{RESET}")
    lines.append("")

    # ── PRIVATE KEYS (highest severity section, shown first if found) ─────────
    if private_keys:
        lines.append(_divider("═"))
        lines.append(f"  {BOLD}{_color('PRIVATE KEYS EXPOSED', SEVERITY_COLORS['critical'])}{RESET}  ({len(private_keys)} found)")
        lines.append(_divider())
        for i, pk in enumerate(private_keys, 1):
            lines.append(f"  [{i:02d}] {_color('CRITICAL', SEVERITY_COLORS['critical'])}  {pk.get('key_type', 'Unknown')} private key")
            lines.append(f"       Repo     : {pk.get('repo', 'unknown')}")
            lines.append(f"       File     : {pk.get('file_path', 'unknown')}")
            lines.append(f"       Commit   : {pk.get('commit_sha', 'unknown')}")
            lines.append(f"       URL      : {pk.get('source_url', '')}")
            for cmd in pk.get("remediation", []):
                lines.append(f"       {_color(cmd, SEVERITY_COLORS['critical'])}")
            lines.append("")

    # ── CERTIFICATES ──────────────────────────────────────────────────────────
    lines.append(_divider("═"))
    lines.append(
        f"  {BOLD}CERTIFICATE FINDINGS{RESET}  "
        f"({len(cert_findings)} total | "
        f"{len(deployed_certs)} active | "
        f"{len(valid_not_dep_certs)} rotated)"
    )
    lines.append(_divider())

    if not cert_findings:
        lines.append("  No certificates found in CT logs.")
    else:
        for i, cert in enumerate(cert_findings[:20], 1):
            dep_status = cert.get("deployment_status", "unknown")
            cert_sev   = cert.get("severity", _severity_from_score(cert.get("risk_score", 0)))
            lines.append(f"  [{i:02d}] {_deployment_label(dep_status, cert_sev)}  {_severity_label(cert.get('risk_score', 0))}")
            lines.append(f"       Issuer   : {cert.get('issuer', 'unknown')[:60]}")
            lines.append(f"       Serial   : {cert.get('serial', 'unknown')}")
            lines.append(f"       Expires  : {cert.get('not_after', 'unknown')}  ({cert.get('days_until_expiry', '?')} days)")
            if cert.get("is_wildcard"):
                lines.append(f"       {_color('Wildcard — all subdomains share this private key', SEVERITY_COLORS['low'])}")
            sans = cert.get("san_domains", [])
            if sans:
                lines.append(f"       SANs     : {', '.join(sans[:4])}" + (" ..." if len(sans) > 4 else ""))
            for cmd in cert.get("remediation", []):
                lines.append(f"       {_color(cmd, SEVERITY_COLORS['medium'])}")
            lines.append("")

        if len(cert_findings) > 20:
            lines.append(f"  ... and {len(cert_findings) - 20} more (see JSON report)")
            lines.append("")

    # ── SECRETS ───────────────────────────────────────────────────────────────
    lines.append(_divider("═"))
    lines.append(f"  {BOLD}SECRETS IN PUBLIC CODE{RESET}  ({len(secret_findings)} found)")
    lines.append(_divider())

    if not secret_findings:
        lines.append("  No secrets found in public GitHub repositories.")
    else:
        for i, secret in enumerate(secret_findings[:15], 1):
            lines.append(f"  [{i:02d}] {_severity_label(secret.get('risk_score', 0))}  {BOLD}{secret.get('secret_type', 'Unknown')}{RESET}")
            lines.append(f"       Value   : {secret.get('raw_value', '****')}")
            lines.append(f"       Repo    : {secret.get('repo', 'unknown')}")
            lines.append(f"       File    : {secret.get('file_path', 'unknown')}")
            lines.append(f"       URL     : {secret.get('source_url', '')}")
            for cmd in secret.get("remediation", []):
                lines.append(f"       {_color(cmd, SEVERITY_COLORS['high'])}")
            lines.append("")

    # ── BREACHES ──────────────────────────────────────────────────────────────
    lines.append(_divider("═"))
    lines.append(f"  {BOLD}DATA BREACH HISTORY{RESET}  ({len(breach_findings)} breaches)")
    lines.append(_divider())

    if not breach_findings:
        lines.append("  No known breaches found for this domain.")
    else:
        for i, breach in enumerate(breach_findings, 1):
            lines.append(f"  [{i:02d}] {_severity_label(breach.get('risk_score', 0))}  {BOLD}{breach.get('breach_name', 'Unknown')}{RESET}")
            lines.append(f"       Date    : {breach.get('breach_date', 'unknown')}")
            lines.append(f"       Records : {breach.get('pwn_count', 0):,}")
            data = breach.get("data_classes", [])
            if data:
                lines.append(f"       Data    : {', '.join(data[:5])}")
            for cmd in breach.get("remediation", []):
                lines.append(f"       {_color(cmd, SEVERITY_COLORS['high'])}")
            lines.append("")

    # ── SHADOW SUBDOMAINS ─────────────────────────────────────────────────────
    if shadow_subs:
        lines.append(_divider("═"))
        lines.append(f"  {BOLD}SHADOW SUBDOMAINS — Takeover Risk{RESET}  ({len(shadow_subs)} found)")
        lines.append(_divider())
        for sh in shadow_subs:
            lines.append(f"  {_severity_label(sh.get('risk_score', 55))}  {sh.get('subdomain', '')}")
            lines.append(f"       Has valid cert but NO DNS record — potential takeover candidate")
            lines.append(f"       Cert serial  : {sh.get('cert_serial', '')}")
            lines.append(f"       Cert expires : {sh.get('cert_expires', '')}")
            for cmd in sh.get("remediation", []):
                lines.append(f"       {_color(cmd, SEVERITY_COLORS['medium'])}")
            lines.append("")

    # ── RECON ─────────────────────────────────────────────────────────────────
    lines.append(_divider("═"))
    lines.append(f"  {BOLD}DNS & EMAIL SECURITY{RESET}")
    lines.append(_divider())

    if not recon_findings:
        lines.append("  No DNS misconfigurations detected.")
    else:
        for finding in recon_findings:
            lines.append(f"  {_severity_label(finding.get('risk_score', 0))}  {finding.get('title', '')}")
            lines.append(f"       {finding.get('detail', '')}")
            for cmd in finding.get("remediation", []):
                lines.append(f"       {_color(cmd, SEVERITY_COLORS['medium'])}")
            lines.append("")

    if subdomains:
        lines.append(f"  Live subdomains discovered: {', '.join(subdomains[:10])}")
        if len(subdomains) > 10:
            lines.append(f"  ... and {len(subdomains) - 10} more")
        lines.append("")

    # ── PRIORITY REMEDIATION ──────────────────────────────────────────────────
    lines.append(_divider("═"))
    lines.append(f"  {BOLD}PRIORITY REMEDIATION CHECKLIST{RESET}")
    lines.append(_divider())

    checklist = []
    if private_keys:
        checklist.append(("CRITICAL", f"{len(private_keys)} private key(s) exposed in public repos — revoke all associated certs immediately"))
    if password_breaches:
        checklist.append(("CRITICAL", "Force password reset for all domain accounts — passwords in breach database"))
    if problem_certs:
        checklist.append(("HIGH", f"{len(problem_certs)} deployed certificate(s) have issues (revoked/expiring) — replace immediately"))
    if critical_secrets:
        checklist.append(("HIGH", f"Rotate {len(critical_secrets)} critical/high severity secret(s) found in public code"))
    if shadow_subs:
        checklist.append(("MEDIUM", f"Block {len(shadow_subs)} shadow subdomain(s) — add DNS records to prevent takeover"))
    if any(f.get("finding_type") == "email_security" for f in recon_findings):
        checklist.append(("MEDIUM", "Fix SPF/DMARC misconfigurations to prevent email spoofing"))

    if not checklist:
        lines.append("  No critical actions identified. Certificates and secrets appear healthy.")
    else:
        for priority, action in checklist:
            color = SEVERITY_COLORS.get(priority.lower(), "")
            lines.append(f"  [{_color(priority, color)}] {action}")

    lines.append("")
    lines.append(_divider("═"))
    lines.append(f"  Full JSON report saved alongside this output.")
    lines.append(f"  {DIM}CertMortem v0.3 — Use responsibly. Only scan domains you own or have permission to test.{RESET}")
    lines.append(_divider("═"))
    lines.append("")

    return "\n".join(lines)


def generate_json_report(results: dict, domain: str) -> dict:
    """Generate structured JSON report from scan results."""
    now = datetime.datetime.utcnow().isoformat() + "Z"

    cert_findings   = results.get("certificates", [])
    secret_findings = results.get("secrets", [])
    private_keys    = results.get("private_keys", [])
    shadow_subs     = results.get("shadow_subdomains", [])
    breach_findings = results.get("breaches", [])
    recon           = results.get("recon", {})

    deployed_certs   = [c for c in cert_findings if c.get("deployment_status") == "active-on-server"]
    valid_not_dep    = [c for c in cert_findings if c.get("deployment_status") == "valid-not-deployed"]
    problem_certs    = [c for c in deployed_certs if c.get("severity") not in ("info", "low")]
    critical_secrets = [s for s in secret_findings if s.get("severity") in ("critical", "high")]

    report = {
        "certmortem_version": "0.3.0",
        "scan_timestamp": now,
        "target_domain": domain,
        "summary": {
            "total_certificates":          len(cert_findings),
            "active_on_server":            len(deployed_certs),
            "active_with_issues":          len(problem_certs),
            "valid_not_deployed":          len(valid_not_dep),
            "private_keys_exposed":        len(private_keys),
            "shadow_subdomains":           len(shadow_subs),
            "secrets_in_public_code":      len(secret_findings),
            "critical_high_secrets":       len(critical_secrets),
            "data_breaches":               len(breach_findings),
            "password_breaches":           len([b for b in breach_findings if b.get("has_passwords")]),
            "live_subdomains_found":       len(recon.get("subdomains", [])),
        },
        "certificates":     cert_findings,
        "secrets":          secret_findings,
        "private_keys":     private_keys,
        "shadow_subdomains": shadow_subs,
        "breaches":         breach_findings,
        "recon":            recon,
        "priority_actions": _build_priority_actions(results, domain),
    }
    return report


def _build_priority_actions(results: dict, domain: str) -> list[dict]:
    actions = []
    breach_findings = results.get("breaches", [])
    secret_findings = results.get("secrets", [])
    private_keys    = results.get("private_keys", [])
    shadow_subs     = results.get("shadow_subdomains", [])
    certs           = results.get("certificates", [])
    recon_findings  = results.get("recon", {}).get("findings", [])

    password_breaches = [b for b in breach_findings if b.get("has_passwords")]
    deployed_certs    = [c for c in certs if c.get("deployment_status") == "active-on-server"]
    problem_certs     = [c for c in deployed_certs if c.get("severity") not in ("info", "low")]
    valid_not_dep     = [c for c in certs if c.get("deployment_status") == "valid-not-deployed"]
    critical_secrets  = [s for s in secret_findings if s.get("severity") in ("critical", "high")]

    # Priority 1: exposed private keys — immediately enables impersonation
    for pk in private_keys:
        actions.append({
            "priority": 1,
            "severity": "critical",
            "action": f"Revoke all certs using exposed {pk.get('key_type','unknown')} private key in {pk.get('repo','')}",
            "reason": f"Private key in public repo at {pk.get('source_url','')} — attacker can impersonate domain without stealing cert",
            "commands": pk.get("remediation", []),
        })

    # Priority 2: password breaches
    if password_breaches:
        actions.append({
            "priority": 2,
            "severity": "critical",
            "action": "Force password reset for all domain accounts",
            "reason": f"Passwords found in {len(password_breaches)} breach(es)",
            "commands": [
                "# Azure AD / Entra: bulk reset via Admin Center → Users → Reset password",
                "# Google Workspace: Admin console → Users → Reset password",
                "# Okta: okta user deactivate && okta user activate  (forces re-auth)",
                "# Then enforce MFA if not already enabled",
            ],
        })

    # Priority 3: deployed certs with actual problems (not just "healthy")
    for c in problem_certs:
        actions.append({
            "priority": 3,
            "severity": c.get("severity", "high"),
            "action": f"Fix {c.get('deployment_status','')} certificate issue on {domain} (serial: {c.get('serial','')})",
            "reason": f"Severity: {c.get('severity','')} — {c.get('ocsp_status','')} OCSP, {c.get('days_until_expiry','')} days until expiry",
            "commands": c.get("remediation", []),
        })

    # Priority 4: critical/high secrets
    for s in critical_secrets:
        actions.append({
            "priority": 4,
            "severity": s.get("severity", "high"),
            "action": f"Rotate {s.get('secret_type','secret')} in {s.get('repo','unknown')}",
            "reason": f"Value {s.get('raw_value','****')} exposed at {s.get('source_url','')}",
            "commands": s.get("remediation", []),
        })

    # Priority 5: shadow subdomains
    for sh in shadow_subs:
        actions.append({
            "priority": 5,
            "severity": "medium",
            "action": f"Block shadow subdomain {sh.get('subdomain','')}",
            "reason": "Valid cert but no DNS record — subdomain takeover candidate",
            "commands": sh.get("remediation", []),
        })

    # Priority 6: informational cert notes (healthy wildcards etc)
    healthy_wildcards = [c for c in deployed_certs if c.get("is_wildcard") and c.get("severity") in ("info", "low")]
    if healthy_wildcards:
        actions.append({
            "priority": 6,
            "severity": "info",
            "action": f"Note: {len(healthy_wildcards)} healthy wildcard cert(s) active on server",
            "reason": "No issues found — logging for incident timeline awareness",
            "commands": [f"# Serial: {c.get('serial','')} | Expires: {c.get('not_after','')}" for c in healthy_wildcards[:3]],
        })

    # Priority 7: DNS/email issues
    if any(f.get("finding_type") == "email_security" for f in recon_findings):
        actions.append({
            "priority": 7,
            "severity": "medium",
            "action": "Fix SPF/DMARC misconfigurations",
            "reason": "Missing or weak email policies allow spoofing of your domain",
            "commands": [
                f"# Check current SPF: dig TXT {domain}",
                f"# Check current DMARC: dig TXT _dmarc.{domain}",
            ],
        })

    return actions


def save_reports(results: dict, domain: str, output_dir: str = ".") -> tuple[str, str]:
    """Save both report formats and return file paths."""
    timestamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    safe_domain = domain.replace(".", "_")
    base = f"certmortem_{safe_domain}_{timestamp}"

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    txt_path = str(Path(output_dir) / f"{base}.txt")
    json_path = str(Path(output_dir) / f"{base}.json")

    terminal_report = generate_terminal_report(results, domain)
    # Strip ANSI codes for file
    import re
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    plain_report = ansi_escape.sub("", terminal_report)

    with open(txt_path, "w") as f:
        f.write(plain_report)

    json_report = generate_json_report(results, domain)
    with open(json_path, "w") as f:
        json.dump(json_report, f, indent=2, default=str)

    return txt_path, json_path
