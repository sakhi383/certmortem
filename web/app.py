"""
CertMortem Web API — Flask backend for the web frontend.
Runs the same scan pipeline as the CLI, streams progress via SSE.
"""

import json
import threading
import queue
import time
import os
from dataclasses import asdict
from flask import Flask, request, jsonify, Response, send_from_directory
from flask_cors import CORS

app = Flask(__name__, static_folder="static", static_url_path="")
CORS(app)

SCAN_RESULTS = {}  # scan_id -> results
SCAN_STATUS = {}   # scan_id -> status dict


def _run_scan(scan_id: str, domain: str, github_token: str = None, hibp_key: str = None):
    from certmortem import ct_scanner, github_scanner, hibp_scanner, recon_scanner

    SCAN_STATUS[scan_id] = {"status": "running", "step": "Starting scan...", "progress": 0}

    try:
        results = {}

        SCAN_STATUS[scan_id].update({"step": "Querying Certificate Transparency logs...", "progress": 10})
        certs = ct_scanner.scan(domain)
        results["certificates"] = [asdict(c) for c in certs]
        SCAN_STATUS[scan_id].update({"step": f"CT logs: {len(certs)} certificates found", "progress": 30})

        SCAN_STATUS[scan_id].update({"step": "Scanning GitHub repositories for secrets and private keys...", "progress": 35})
        github_data = github_scanner.scan(domain, github_token, results["certificates"])
        results["secrets"]           = [asdict(s)  for s in github_data["secrets"]]
        results["private_keys"]      = [asdict(p)  for p in github_data["private_keys"]]
        results["shadow_subdomains"] = [asdict(sh) for sh in github_data["shadow_subdomains"]]
        SCAN_STATUS[scan_id].update({
            "step": f"GitHub: {len(results['secrets'])} secrets, {len(results['private_keys'])} private keys, {len(results['shadow_subdomains'])} shadow subdomains",
            "progress": 60
        })

        SCAN_STATUS[scan_id].update({"step": "Checking HIBP breach database...", "progress": 65})
        hibp_data = hibp_scanner.scan(domain, hibp_key)
        results["breaches"] = [asdict(b) for b in hibp_data["breaches"]]
        SCAN_STATUS[scan_id].update({"step": f"HIBP: {len(hibp_data['breaches'])} breaches found", "progress": 80})

        SCAN_STATUS[scan_id].update({"step": "Running DNS & recon checks...", "progress": 85})
        recon_data = recon_scanner.scan(domain)
        results["recon"] = {
            "findings": [asdict(f) for f in recon_data["findings"]],
            "subdomains": recon_data["subdomains"],
        }
        SCAN_STATUS[scan_id].update({"step": "Generating report...", "progress": 95})

        # Build summary
        cert_list = results["certificates"]
        secret_list = results["secrets"]
        breach_list = results["breaches"]
        active_certs = [c for c in cert_list if c.get("still_valid")]
        critical_secrets = [s for s in secret_list if s.get("severity") in ("critical", "high")]
        password_breaches = [b for b in breach_list if b.get("has_passwords")]

        from certmortem.reporter import generate_json_report, _build_priority_actions
        full_report = generate_json_report(results, domain)

        SCAN_RESULTS[scan_id] = full_report
        SCAN_STATUS[scan_id] = {
            "status": "complete",
            "step": "Scan complete",
            "progress": 100,
        }

    except Exception as e:
        SCAN_STATUS[scan_id] = {
            "status": "error",
            "step": f"Error: {str(e)}",
            "progress": 0,
        }


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/api/scan", methods=["POST"])
def start_scan():
    data = request.json or {}
    domain = data.get("domain", "").strip()
    if not domain:
        return jsonify({"error": "domain is required"}), 400

    domain = domain.lower().removeprefix("https://").removeprefix("http://").split("/")[0]

    import uuid
    scan_id = str(uuid.uuid4())[:8]

    github_token = data.get("github_token") or os.environ.get("GITHUB_TOKEN")
    hibp_key = data.get("hibp_key") or os.environ.get("HIBP_API_KEY")

    thread = threading.Thread(
        target=_run_scan,
        args=(scan_id, domain, github_token, hibp_key),
        daemon=True,
    )
    thread.start()

    return jsonify({"scan_id": scan_id, "domain": domain})


@app.route("/api/scan/<scan_id>/status")
def scan_status(scan_id: str):
    status = SCAN_STATUS.get(scan_id, {"status": "not_found"})
    return jsonify(status)


@app.route("/api/scan/<scan_id>/results")
def scan_results(scan_id: str):
    if scan_id not in SCAN_RESULTS:
        status = SCAN_STATUS.get(scan_id, {})
        if status.get("status") == "error":
            return jsonify({"error": status.get("step", "Scan failed")}), 500
        return jsonify({"error": "Results not ready yet"}), 404
    return jsonify(SCAN_RESULTS[scan_id])


@app.route("/api/scan/<scan_id>/stream")
def scan_stream(scan_id: str):
    """Server-sent events stream for real-time progress."""
    def generate():
        while True:
            status = SCAN_STATUS.get(scan_id, {"status": "not_found"})
            yield f"data: {json.dumps(status)}\n\n"
            if status.get("status") in ("complete", "error", "not_found"):
                break
            time.sleep(0.5)

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5001))
    print(f"\n  CertMortem Web UI running at http://localhost:{port}\n")
    app.run(host="0.0.0.0", port=port, debug=False)
