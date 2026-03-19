from flask import Flask, render_template, request, jsonify, send_file
import socket
import ssl
import requests
import re
import json
import os
import datetime
from urllib.parse import urlparse

app = Flask(__name__)
REPORTS_DIR = "reports"
os.makedirs(REPORTS_DIR, exist_ok=True)


# ─────────────────────────────────────────────
#  SCANNER FUNCTIONS
# ─────────────────────────────────────────────

def check_https(url):
    """Check if the site uses HTTPS."""
    return {
        "check": "HTTPS Enabled",
        "status": "PASS" if url.startswith("https://") else "FAIL",
        "detail": "Site uses HTTPS (encrypted connection)."
                  if url.startswith("https://")
                  else "Site does NOT use HTTPS. Data is transmitted in plain text.",
        "severity": "LOW" if url.startswith("https://") else "HIGH"
    }


def check_open_ports(hostname):
    """Scan common ports."""
    common_ports = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        80: "HTTP", 443: "HTTPS", 3306: "MySQL", 5432: "PostgreSQL",
        6379: "Redis", 8080: "HTTP-Alt", 27017: "MongoDB"
    }
    open_ports = []
    risky_ports = [21, 23, 3306, 5432, 6379, 27017]

    for port, service in common_ports.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((hostname, port))
            if result == 0:
                open_ports.append({"port": port, "service": service,
                                   "risky": port in risky_ports})
            sock.close()
        except Exception:
            pass

    risky_open = [p for p in open_ports if p["risky"]]
    return {
        "check": "Open Ports",
        "status": "WARN" if risky_open else "PASS",
        "detail": f"Open ports found: {[p['port'] for p in open_ports]}. "
                  f"Risky ports exposed: {[p['port'] for p in risky_open]}"
                  if open_ports else "No common risky ports found open.",
        "severity": "HIGH" if risky_open else "LOW",
        "open_ports": open_ports
    }


def check_security_headers(url):
    """Check for missing security headers."""
    important_headers = {
        "X-Frame-Options": "Prevents clickjacking attacks.",
        "X-Content-Type-Options": "Prevents MIME-type sniffing.",
        "Content-Security-Policy": "Prevents XSS and data injection attacks.",
        "Strict-Transport-Security": "Enforces HTTPS connections.",
        "Referrer-Policy": "Controls referrer information.",
        "Permissions-Policy": "Controls browser feature access."
    }
    missing = []
    present = []
    try:
        resp = requests.get(url, timeout=5, verify=False)
        for header, desc in important_headers.items():
            if header.lower() in [h.lower() for h in resp.headers]:
                present.append(header)
            else:
                missing.append({"header": header, "desc": desc})
    except Exception as e:
        return {
            "check": "Security Headers",
            "status": "ERROR",
            "detail": f"Could not fetch headers: {str(e)}",
            "severity": "MEDIUM",
            "missing": [], "present": []
        }

    return {
        "check": "Security Headers",
        "status": "FAIL" if missing else "PASS",
        "detail": f"{len(missing)} important security headers are missing."
                  if missing else "All important security headers are present.",
        "severity": "HIGH" if len(missing) > 3 else "MEDIUM" if missing else "LOW",
        "missing": missing,
        "present": present
    }


def check_ssl_certificate(hostname):
    """Check SSL certificate validity."""
    try:
        ctx = ssl.create_default_context()
        conn = ctx.wrap_socket(socket.socket(), server_hostname=hostname)
        conn.settimeout(5)
        conn.connect((hostname, 443))
        cert = conn.getpeercert()
        conn.close()

        expire_str = cert.get("notAfter", "")
        expire_date = datetime.datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
        days_left = (expire_date - datetime.datetime.utcnow()).days

        status = "PASS" if days_left > 30 else "WARN" if days_left > 0 else "FAIL"
        return {
            "check": "SSL Certificate",
            "status": status,
            "detail": f"SSL certificate is valid. Expires in {days_left} days ({expire_date.strftime('%Y-%m-%d')})."
                      if days_left > 0
                      else "SSL certificate has EXPIRED.",
            "severity": "LOW" if days_left > 30 else "HIGH"
        }
    except ssl.SSLCertVerificationError:
        return {"check": "SSL Certificate", "status": "FAIL",
                "detail": "SSL certificate verification failed. Certificate may be self-signed or invalid.",
                "severity": "HIGH"}
    except Exception as e:
        return {"check": "SSL Certificate", "status": "ERROR",
                "detail": f"Could not check SSL: {str(e)}", "severity": "MEDIUM"}


def check_xss_indicators(url):
    """Basic XSS indicator check."""
    xss_payloads = ["<script>", "javascript:", "onerror=", "onload=", "alert("]
    try:
        resp = requests.get(url, timeout=5, verify=False)
        found = [p for p in xss_payloads if p.lower() in resp.text.lower()]
        return {
            "check": "XSS Indicators",
            "status": "WARN" if found else "PASS",
            "detail": f"Potential XSS indicators found in response: {found}"
                      if found else "No obvious XSS indicators found in page response.",
            "severity": "HIGH" if found else "LOW"
        }
    except Exception as e:
        return {"check": "XSS Indicators", "status": "ERROR",
                "detail": f"Could not check XSS: {str(e)}", "severity": "MEDIUM"}


def check_sql_injection_indicators(url):
    """Basic SQL injection indicator check."""
    sql_errors = [
        "sql syntax", "mysql_fetch", "ora-", "syntax error",
        "unclosed quotation", "sqlstate", "pg_query", "sqlite"
    ]
    test_url = url.rstrip("/") + "/?id=1'"
    try:
        resp = requests.get(test_url, timeout=5, verify=False)
        found = [e for e in sql_errors if e in resp.text.lower()]
        return {
            "check": "SQL Injection Indicators",
            "status": "WARN" if found else "PASS",
            "detail": f"Possible SQL error messages detected in response: {found}"
                      if found else "No obvious SQL injection indicators found.",
            "severity": "CRITICAL" if found else "LOW"
        }
    except Exception as e:
        return {"check": "SQL Injection Indicators", "status": "ERROR",
                "detail": f"Could not check SQLi: {str(e)}", "severity": "MEDIUM"}


def check_server_info(url):
    """Check if server leaks version info."""
    try:
        resp = requests.get(url, timeout=5, verify=False)
        server = resp.headers.get("Server", "")
        x_powered = resp.headers.get("X-Powered-By", "")
        leaking = bool(server or x_powered)
        detail = []
        if server:
            detail.append(f"Server: {server}")
        if x_powered:
            detail.append(f"X-Powered-By: {x_powered}")
        return {
            "check": "Server Info Disclosure",
            "status": "WARN" if leaking else "PASS",
            "detail": "Server is leaking version info — " + ", ".join(detail)
                      if leaking else "Server does not expose version information.",
            "severity": "MEDIUM" if leaking else "LOW"
        }
    except Exception as e:
        return {"check": "Server Info Disclosure", "status": "ERROR",
                "detail": str(e), "severity": "LOW"}


# ─────────────────────────────────────────────
#  ROUTES
# ─────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()
    raw_url = data.get("url", "").strip()

    if not raw_url:
        return jsonify({"error": "No URL provided"}), 400

    # Ensure scheme
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url

    try:
        parsed = urlparse(raw_url)
        hostname = parsed.hostname
        if not hostname:
            return jsonify({"error": "Invalid URL"}), 400
    except Exception:
        return jsonify({"error": "Invalid URL format"}), 400

    results = []
    results.append(check_https(raw_url))
    results.append(check_ssl_certificate(hostname))
    results.append(check_open_ports(hostname))
    results.append(check_security_headers(raw_url))
    results.append(check_server_info(raw_url))
    results.append(check_xss_indicators(raw_url))
    results.append(check_sql_injection_indicators(raw_url))

    # Score
    severity_score = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 0}
    status_weight  = {"FAIL": 1, "WARN": 0.5, "ERROR": 0.3, "PASS": 0}
    total_risk = sum(
        severity_score.get(r["severity"], 0) * status_weight.get(r["status"], 0)
        for r in results
    )
    if total_risk == 0:
        grade = "A"
    elif total_risk <= 15:
        grade = "B"
    elif total_risk <= 35:
        grade = "C"
    elif total_risk <= 60:
        grade = "D"
    else:
        grade = "F"

    summary = {
        "url": raw_url,
        "hostname": hostname,
        "scanned_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_checks": len(results),
        "passed": sum(1 for r in results if r["status"] == "PASS"),
        "failed": sum(1 for r in results if r["status"] == "FAIL"),
        "warnings": sum(1 for r in results if r["status"] == "WARN"),
        "grade": grade,
        "risk_score": round(total_risk, 1)
    }

    # Save report
    report_name = f"{hostname}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    report_path = os.path.join(REPORTS_DIR, report_name)
    with open(report_path, "w") as f:
        json.dump({"summary": summary, "results": results}, f, indent=2)

    return jsonify({"summary": summary, "results": results, "report_file": report_name})


@app.route("/download/<filename>")
def download_report(filename):
    path = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(path):
        return "Report not found", 404

    # Generate a nice text report
    with open(path) as f:
        data = json.load(f)

    lines = [
        "=" * 60,
        "     VULNERABILITY SCAN REPORT",
        "     Generated by VulnScanner — Himanshi Yadav",
        "=" * 60,
        f"  Target   : {data['summary']['url']}",
        f"  Scanned  : {data['summary']['scanned_at']}",
        f"  Grade    : {data['summary']['grade']}",
        f"  Risk Score: {data['summary']['risk_score']}",
        f"  Checks   : {data['summary']['total_checks']} total | "
        f"{data['summary']['passed']} passed | "
        f"{data['summary']['failed']} failed | "
        f"{data['summary']['warnings']} warnings",
        "=" * 60, ""
    ]
    for r in data["results"]:
        lines.append(f"[{r['status']}] {r['check']}  (Severity: {r['severity']})")
        lines.append(f"       {r['detail']}")
        lines.append("")

    lines += ["=" * 60, "END OF REPORT", "=" * 60]
    txt_path = path.replace(".json", ".txt")
    with open(txt_path, "w") as f:
        f.write("\n".join(lines))

    return send_file(txt_path, as_attachment=True,
                     download_name=f"vuln_report_{data['summary']['hostname']}.txt")


if __name__ == "__main__":
    app.run(debug=True)
