CertMortem

CertMortem is a domain-focused security analysis tool that performs post-breach credential forensics by correlating multiple public data sources.

Overview

Given a target domain, CertMortem analyzes:

Certificate Transparency logs (CT logs)

Live TLS deployments using handshake verification

Public secret exposure in GitHub repositories

Breach intelligence from HaveIBeenPwned

DNS configuration including SPF, DMARC, DNSSEC, and MX

It then generates a prioritized report highlighting potential risks and recommended remediation actions.

Features

Detects all certificates issued for a domain from CT logs

Verifies which certificate is actively deployed on the server

Differentiates between active and historical certificates

Identifies publicly exposed secrets related to the domain

Checks SPF and DMARC configurations for email spoofing risks

Performs subdomain enumeration and DNS checks

Provides severity-based risk scoring and remediation guidance

How It Works

Input a domain, then the tool:

Queries CT logs using crt.sh

Performs a TLS handshake to verify the deployed certificate

Searches GitHub for domain-related secrets

Checks breach databases using HIBP

Analyzes DNS records such as SPF and DMARC

Output: A complete risk assessment with remediation steps.

Installation

Clone the repository from GitHub and navigate into the project folder.

Create and activate a virtual environment if you want to isolate dependencies.

Install dependencies using pip install -r requirements.txt and then install the project with pip install -e .

Usage

CLI usage:

Run the command certmortem scan example.com

Web interface:

Navigate to the web folder and run python app.py

Then open your browser and go to http://localhost:5001

Example Output

Active certificates currently deployed on the server

Historical certificates found in CT logs

Detected secrets if any are exposed

DNS misconfigurations such as weak SPF or missing DMARC

Severity-based risk summary

Recommended remediation actions

Scope

This tool performs domain-scoped analysis.
It identifies certificates and publicly exposed secrets associated with the target domain.
It does not perform global secret scanning across all repositories.

Disclaimer

This tool is intended for educational and defensive security purposes only.
Do not use it against systems you do not own or do not have permission to test.

License

MIT License