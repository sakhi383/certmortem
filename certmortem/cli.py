#!/usr/bin/env python3
"""
CertMortem CLI — Post-Breach Certificate & Secret Forensics

Usage:
    certmortem scan <domain> [options]

Options:
    --github-token TOKEN    GitHub API token (higher rate limits)
    --hibp-key KEY          HaveIBeenPwned API key (required for paste lookups)
    --output DIR            Output directory for reports (default: ./reports)
    --no-color              Disable colored terminal output
    --json-only             Skip terminal report, only save JSON
    -q, --quiet             Minimal output
    -h, --help              Show this help message
"""

import sys
import os
import argparse
import threading
import time
import json
from dataclasses import asdict
from typing import Optional


def _spinner(stop_event: threading.Event, message: str):
    frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    i = 0
    while not stop_event.is_set():
        sys.stderr.write(f"\r\033[36m{frames[i % len(frames)]}\033[0m  {message}   ")
        sys.stderr.flush()
        i += 1
        time.sleep(0.1)
    sys.stderr.write("\r" + " " * (len(message) + 8) + "\r")
    sys.stderr.flush()


def _run_with_spinner(fn, message: str, *args, **kwargs):
    stop = threading.Event()
    t = threading.Thread(target=_spinner, args=(stop, message), daemon=True)
    t.start()
    try:
        result = fn(*args, **kwargs)
    finally:
        stop.set()
        t.join()
    return result


def scan_domain(
    domain: str,
    github_token: Optional[str] = None,
    hibp_api_key: Optional[str] = None,
    quiet: bool = False,
    output_dir: str = "./reports",
) -> dict:
    from certmortem import ct_scanner, github_scanner, hibp_scanner, recon_scanner, reporter

    domain = domain.lower().strip().removeprefix("https://").removeprefix("http://").split("/")[0]

    if not quiet:
        print(f"\n  \033[1mCertMortem\033[0m — scanning {domain}\n")

    results = {}

    # 1. Certificate Transparency
    if not quiet:
        certs = _run_with_spinner(ct_scanner.scan, f"Scanning CT logs for {domain}...", domain)
    else:
        certs = ct_scanner.scan(domain)
    results["certificates"] = [asdict(c) for c in certs]
    if not quiet:
        print(f"  \033[92m✓\033[0m  CT logs: {len(certs)} certificates found ({len([c for c in certs if c.still_valid])} still valid)")

    # 2. GitHub secret scanning + private key detection + shadow subdomains
    if not quiet:
        github_data = _run_with_spinner(
            github_scanner.scan,
            f"Scanning GitHub public repos for secrets and private keys...",
            domain, github_token, results["certificates"]
        )
    else:
        github_data = github_scanner.scan(domain, github_token, results["certificates"])

    results["secrets"]           = [asdict(s) for s in github_data["secrets"]]
    results["private_keys"]      = [asdict(p) for p in github_data["private_keys"]]
    results["shadow_subdomains"] = [asdict(sh) for sh in github_data["shadow_subdomains"]]

    if not quiet:
        pk_count  = len(github_data["private_keys"])
        sh_count  = len(github_data["shadow_subdomains"])
        sec_count = len(github_data["secrets"])
        pk_warn   = f"  \033[91m⚠ {pk_count} PRIVATE KEY(S) FOUND — CRITICAL\033[0m" if pk_count else ""
        print(f"  \033[92m✓\033[0m  GitHub: {sec_count} secrets, {pk_count} private keys, {sh_count} shadow subdomains")
        if pk_warn:
            print(pk_warn)

    # 3. HaveIBeenPwned
    if not quiet:
        hibp_data = _run_with_spinner(
            hibp_scanner.scan,
            f"Checking HIBP breach database...",
            domain, hibp_api_key
        )
    else:
        hibp_data = hibp_scanner.scan(domain, hibp_api_key)
    results["breaches"] = [asdict(b) for b in hibp_data["breaches"]]
    if not quiet:
        print(f"  \033[92m✓\033[0m  HIBP: {len(hibp_data['breaches'])} breaches found")

    # 4. Recon (DNS, SPF, DMARC, subdomains)
    if not quiet:
        recon_data = _run_with_spinner(
            recon_scanner.scan,
            f"Running DNS & recon checks...",
            domain
        )
    else:
        recon_data = recon_scanner.scan(domain)
    results["recon"] = {
        "findings": [asdict(f) for f in recon_data["findings"]],
        "subdomains": recon_data["subdomains"],
    }
    if not quiet:
        print(f"  \033[92m✓\033[0m  Recon: {len(recon_data['findings'])} DNS issues, {len(recon_data['subdomains'])} subdomains")

    # Generate and save reports
    txt_path, json_path = reporter.save_reports(results, domain, output_dir)

    # Print terminal report
    if not quiet:
        from certmortem.reporter import generate_terminal_report
        print(generate_terminal_report(results, domain))
        print(f"\n  Reports saved:")
        print(f"    Text : {txt_path}")
        print(f"    JSON : {json_path}\n")

    return results


def main():
    parser = argparse.ArgumentParser(
        description="CertMortem — Post-Breach Certificate & Secret Forensics",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("command", choices=["scan"], help="Command to run")
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument("--github-token", default=os.environ.get("GITHUB_TOKEN"), help="GitHub API token")
    parser.add_argument("--hibp-key", default=os.environ.get("HIBP_API_KEY"), help="HaveIBeenPwned API key")
    parser.add_argument("--output", default="./reports", help="Output directory")
    parser.add_argument("--json-only", action="store_true", help="Only output JSON")
    parser.add_argument("-q", "--quiet", action="store_true", help="Minimal output")

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)

    args = parser.parse_args()

    if args.command == "scan":
        try:
            scan_domain(
                domain=args.domain,
                github_token=args.github_token,
                hibp_api_key=args.hibp_key,
                quiet=args.quiet,
                output_dir=args.output,
            )
        except KeyboardInterrupt:
            print("\n\n  Scan interrupted.\n")
            sys.exit(1)
        except Exception as e:
            print(f"\n  \033[91mError:\033[0m {e}\n")
            sys.exit(1)


if __name__ == "__main__":
    main()
