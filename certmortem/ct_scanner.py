"""
Certificate Transparency scanner — queries crt.sh for all certs issued to a domain.

Key improvement over v0.1:
  Three-state deployment check per certificate:
    - "active-on-server"    : valid + confirmed deployed via TLS handshake
    - "valid-not-deployed"  : still unexpired but server uses a different cert
    - "expired"             : past not_after date
    - "revoked"             : OCSP confirms revocation

  Multi-IP check handles CDN-hosted sites (Cloudflare, Fastly, etc.) where
  different edge servers may present different certificates.
"""

import ssl
import socket
import datetime
import hashlib
import requests
from dataclasses import dataclass, field
from typing import Optional
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.ocsp import (
    OCSPRequestBuilder, load_der_ocsp_response,
    OCSPResponseStatus, OCSPCertStatus,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtensionOID, AuthorityInformationAccessOID


# ── Constants ─────────────────────────────────────────────────────────────────

CRT_SH_URL = "https://crt.sh/?q={domain}&output=json"
TIMEOUT = 15
TLS_TIMEOUT = 8
MAX_IPS_TO_CHECK = 4   # for CDN hosts, check up to this many resolved IPs


# ── Data model ────────────────────────────────────────────────────────────────

@dataclass
class CertFinding:
    domain: str
    issuer: str
    serial: str
    not_before: str
    not_after: str
    is_expired: bool
    is_revoked: Optional[bool]      # None = could not determine
    ocsp_status: str                # "good"|"revoked"|"unknown"|"error"|"expired"
    deployment_status: str          # "active-on-server"|"valid-not-deployed"|"expired"|"revoked"
    severity: str                   # "info"|"low"|"medium"|"high"|"critical" — derived from risk
    san_domains: list
    fingerprint_sha256: str
    still_valid: bool               # not expired AND not revoked
    is_deployed: bool               # confirmed via live TLS handshake
    is_wildcard: bool
    days_until_expiry: int          # negative if expired
    risk_score: int                 # 0-100
    remediation: list = field(default_factory=list)


# ── CT log query ──────────────────────────────────────────────────────────────

def query_ct_logs(domain: str) -> list[dict]:
    """Query crt.sh for all certificates issued to domain and subdomains."""
    url = CRT_SH_URL.format(domain=f"%.{domain}")
    try:
        resp = requests.get(url, timeout=TIMEOUT)
        resp.raise_for_status()
        entries = resp.json()
        seen, unique = set(), []
        for e in entries:
            key = e.get("serial_number", e.get("id", ""))
            if key not in seen:
                seen.add(key)
                unique.append(e)
        return unique
    except Exception:
        return []


# ── Live TLS verification ─────────────────────────────────────────────────────

def _resolve_ips(hostname: str) -> list[str]:
    """Resolve all IPv4 addresses for a hostname (for CDN multi-IP checks)."""
    try:
        results = socket.getaddrinfo(hostname, 443, socket.AF_INET)
        ips = list(dict.fromkeys(r[4][0] for r in results))  # deduplicate, preserve order
        return ips[:MAX_IPS_TO_CHECK]
    except Exception:
        return []


def _fetch_cert_from_ip(ip: str, hostname: str, port: int = 443) -> Optional[x509.Certificate]:
    """
    Fetch the TLS certificate from a specific IP, using hostname for SNI.
    This handles CDN setups where the same domain resolves to many IPs.
    """
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=TLS_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                der = ssock.getpeercert(binary_form=True)
                return x509.load_der_x509_certificate(der, default_backend())
    except Exception:
        return None


def get_deployed_serials(hostname: str, port: int = 443) -> set[str]:
    """
    Return the set of certificate serial numbers (hex, lowercase) currently
    deployed across all resolved IPs for a hostname.

    Checking multiple IPs catches CDN edge servers that may rotate certs
    independently or serve different certificates at the same time.
    """
    serials = set()
    ips = _resolve_ips(hostname)
    if not ips:
        # Fallback: try connecting directly to the hostname
        ips = [hostname]

    for ip in ips:
        cert = _fetch_cert_from_ip(ip, hostname, port)
        if cert:
            serials.add(format(cert.serial_number, 'x').lower())

    return serials


def is_cert_deployed(ct_serial: str, hostname: str) -> bool:
    """
    Check whether a certificate (identified by its serial from CT logs) is
    currently deployed on the server.  Compares against all resolved IPs.
    """
    deployed = get_deployed_serials(hostname)
    return ct_serial.lower().lstrip('0') in {s.lstrip('0') for s in deployed}


# ── OCSP revocation check ─────────────────────────────────────────────────────

def check_ocsp(cert: x509.Certificate, issuer_cert: Optional[x509.Certificate] = None) -> str:
    """
    Check OCSP revocation status for a live certificate object.
    Returns "good" | "revoked" | "unknown" | "error".
    """
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
        ocsp_url = issuer_url = None
        for access in aia.value:
            if access.access_method == AuthorityInformationAccessOID.OCSP:
                ocsp_url = access.access_location.value
            elif access.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                issuer_url = access.access_location.value

        if not ocsp_url:
            return "unknown"

        if issuer_cert is None and issuer_url:
            try:
                r = requests.get(issuer_url, timeout=10)
                try:
                    issuer_cert = x509.load_der_x509_certificate(r.content, default_backend())
                except Exception:
                    issuer_cert = x509.load_pem_x509_certificate(r.content, default_backend())
            except Exception:
                return "unknown"

        if issuer_cert is None:
            return "unknown"

        builder = OCSPRequestBuilder().add_certificate(cert, issuer_cert, hashes.SHA1())
        req_data = builder.build().public_bytes(serialization.Encoding.DER)

        resp = requests.post(
            ocsp_url,
            data=req_data,
            headers={"Content-Type": "application/ocsp-request"},
            timeout=10,
        )
        ocsp_resp = load_der_ocsp_response(resp.content)

        if ocsp_resp.response_status != OCSPResponseStatus.SUCCESSFUL:
            return "unknown"

        s = ocsp_resp.certificate_status
        if s == OCSPCertStatus.GOOD:    return "good"
        if s == OCSPCertStatus.REVOKED: return "revoked"
        return "unknown"
    except Exception:
        return "error"


# ── CT entry parser ───────────────────────────────────────────────────────────

def parse_ct_entry(entry: dict, domain: str, deployed_serials: set[str]) -> CertFinding:
    """
    Convert a crt.sh JSON entry into a CertFinding.

    deployed_serials: pre-fetched set of serials currently on the server,
    so we only do one TLS handshake per domain rather than one per cert.
    """
    now = datetime.datetime.utcnow()
    not_after_str  = entry.get("not_after", "")
    not_before_str = entry.get("not_before", "")

    try:
        not_after = datetime.datetime.fromisoformat(not_after_str.replace("Z", ""))
    except Exception:
        not_after = now - datetime.timedelta(days=1)

    try:
        not_before = datetime.datetime.fromisoformat(not_before_str.replace("Z", ""))
    except Exception:
        not_before = now

    is_expired = now > not_after
    days_until_expiry = (not_after - now).days  # negative if expired

    name_value = entry.get("name_value", "")
    san_domains = [n.strip() for n in name_value.split("\n") if n.strip()]
    is_wildcard = any("*." in s for s in san_domains)

    issuer = entry.get("issuer_name", "Unknown CA")
    serial = str(entry.get("serial_number", "unknown")).lower()
    fingerprint = hashlib.sha256(serial.encode()).hexdigest()[:16] + "..."

    # ── Deployment check ──────────────────────────────────────────────────────
    # Compare the CT serial against the pre-fetched set of deployed serials.
    # Strip leading zeros before comparison (CAs sometimes differ on padding).
    is_deployed = (
        not is_expired and
        bool(deployed_serials) and
        serial.lstrip('0') in {s.lstrip('0') for s in deployed_serials}
    )

    # ── OCSP for deployed, non-expired certs only ─────────────────────────────
    ocsp_status = "unknown"
    is_revoked: Optional[bool] = None

    if not is_expired and is_deployed:
        # Fetch the live cert object for OCSP (we already know it's deployed)
        live_cert = _fetch_cert_from_ip(
            list(_resolve_ips(domain) or [domain])[0], domain
        )
        if live_cert:
            ocsp_status = check_ocsp(live_cert)
            is_revoked = (ocsp_status == "revoked") or None if ocsp_status not in ("good", "revoked") else (ocsp_status == "revoked")

    if is_expired:
        ocsp_status = "expired"

    still_valid = not is_expired and (is_revoked is not True)

    # ── Deployment status label ───────────────────────────────────────────────
    if is_expired:
        deployment_status = "expired"
    elif ocsp_status == "revoked":
        deployment_status = "revoked"
    elif is_deployed:
        deployment_status = "active-on-server"
    else:
        deployment_status = "valid-not-deployed"

    # ── Risk scoring ──────────────────────────────────────────────────────────
    # Principle: risk reflects actual evidence of a problem, not just presence.
    # A healthy deployed cert is INFO — that is the expected state.
    # Risk escalates only when there is a concrete signal of misconfiguration or compromise.
    #
    # Score bands (mirrors reporter.py):
    #   0-19  : info
    #   20-39 : low
    #   40-59 : medium
    #   60-79 : high
    #   80-100: critical

    risk = 0

    if deployment_status == "active-on-server":
        if ocsp_status == "revoked":
            risk = 90    # Deployed but revoked — browsers reject it, fix immediately
        elif ocsp_status == "error":
            risk = 45    # OCSP unreachable — possible stapling misconfiguration
        elif 0 < days_until_expiry <= 7:
            risk = 65    # Expiring within 7 days — will break very soon
        elif 0 < days_until_expiry <= 30:
            risk = 40    # Expiring within 30 days — plan renewal
        elif is_wildcard:
            risk = 20    # Healthy wildcard — note blast radius, not a problem
        else:
            risk = 10    # Healthy cert — expected state, informational only

    elif deployment_status == "valid-not-deployed":
        risk = 30 if is_wildcard else 15   # rotated away; wildcard warrants key-deletion check

    elif deployment_status == "revoked":
        risk = 5         # already handled, just log it
    # expired: 0

    # ── Severity label ────────────────────────────────────────────────────────
    if risk >= 80:   severity = "critical"
    elif risk >= 60: severity = "high"
    elif risk >= 40: severity = "medium"
    elif risk >= 20: severity = "low"
    else:            severity = "info"

    # ── Remediation ───────────────────────────────────────────────────────────
    remediation = []

    if deployment_status == "active-on-server":
        if ocsp_status == "revoked":
            remediation.append(f"# CRITICAL: Deployed cert is OCSP-revoked — browsers will reject it")
            remediation.append(f"# Let's Encrypt: certbot certonly -d {domain} --force-renewal")
            remediation.append(f"# Then restart your web server to load the new cert")
        elif 0 < days_until_expiry <= 7:
            remediation.append(f"# Expires in {days_until_expiry} day(s) — renew immediately")
            remediation.append(f"# Let's Encrypt: certbot renew --force-renewal")
        elif 0 < days_until_expiry <= 30:
            remediation.append(f"# Expires in {days_until_expiry} days — check auto-renewal is running")
            remediation.append(f"# Verify certbot timer: systemctl status certbot.timer")
        elif is_wildcard:
            remediation.append(f"# Wildcard cert covers *.{domain} — all subdomains share this private key")
            remediation.append(f"# If a breach occurred, verify this key was not exposed in any repo or config")
            remediation.append(f"# openssl s_client -connect {domain}:443 2>/dev/null | openssl x509 -noout -serial -issuer")
        else:
            remediation.append(f"# Certificate is healthy — no action needed")
            remediation.append(f"# Serial: {serial}")

    elif deployment_status == "valid-not-deployed":
        remediation.append(f"# Rotated cert — server now uses a newer certificate")
        remediation.append(f"# Serial: {serial}")
        if is_wildcard:
            remediation.append(f"# Verify the old private key for this wildcard was securely deleted")
            remediation.append(f"# Check git history: git log -p | grep -i 'PRIVATE KEY'")
        else:
            remediation.append(f"# No action needed unless a breach occurred")

    elif deployment_status == "revoked":
        remediation.append(f"# Already revoked — no further action needed")

    return CertFinding(
        domain=domain,
        issuer=issuer,
        serial=serial,
        not_before=not_before_str,
        not_after=not_after_str,
        is_expired=is_expired,
        is_revoked=is_revoked,
        ocsp_status=ocsp_status,
        deployment_status=deployment_status,
        severity=severity,
        san_domains=san_domains,
        fingerprint_sha256=fingerprint,
        still_valid=still_valid,
        is_deployed=is_deployed,
        is_wildcard=is_wildcard,
        days_until_expiry=days_until_expiry,
        risk_score=min(risk, 100),
        remediation=remediation,
    )


# ── Main scan entry point ─────────────────────────────────────────────────────

def scan(domain: str) -> list[CertFinding]:
    """
    Full CT scan for a domain.

    Fetches deployed certificate serials ONCE (checking all resolved IPs),
    then compares every CT log entry against that set — no redundant TLS
    handshakes per certificate.
    """
    entries = query_ct_logs(domain)

    # Single multi-IP TLS handshake to get all currently-deployed serials
    deployed_serials = get_deployed_serials(domain)

    findings = [parse_ct_entry(e, domain, deployed_serials) for e in entries]
    findings.sort(key=lambda f: f.risk_score, reverse=True)
    return findings
