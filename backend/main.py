import re
import random
from datetime import datetime
from typing import List, Dict
from fastapi import FastAPI, UploadFile, File
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="SentinelLog — Cybersecurity Log Monitor")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# इन-मेमोरी लॉग्स, अलर्ट्स और ब्लॉक किए गए IPs
logs_db: List[Dict] = []
blocked_ips: set = {"185.220.101.45"}
failed_login_tracker: Dict[str, int] = {}

# थ्रेट डिटेक्शन रूल्स (Regex Patterns)
THREAT_SIGNATURES = [
    ("SQL Injection", "CRITICAL", re.compile(r"(UNION\s+SELECT|OR\s+1=1|DROP\s+TABLE|'--)", re.IGNORECASE)),
    ("XSS Attempt", "HIGH", re.compile(r"(<script>|javascript:|onerror=|onload=)", re.IGNORECASE)),
    ("Path Traversal", "HIGH", re.compile(r"(\.\./\.\./|/etc/passwd|boot\.ini)", re.IGNORECASE)),
    ("Admin Scan", "MEDIUM", re.compile(r"(/wp-admin|/phpmyadmin|/\.env|/admin/config)", re.IGNORECASE)),
]

class LogEntry(BaseModel):
    raw_log: str

def analyze_log_line(line: str) -> Dict:
    # IP एड्रेस और स्टेटस कोड निकालें
    ip_match = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
    ip = ip_match.group(1) if ip_match else "192.168.1.10"
    
    status_match = re.search(r"\s(200|401|403|404|500)\s", f" {line} ")
    status = status_match.group(1) if status_match else "200"

    threat_type = "Normal Traffic"
    severity = "LOW"

    # 1. सिग्नेचर मैचिंग चेक करें
    for name, sev, pattern in THREAT_SIGNATURES:
        if pattern.search(line):
            threat_type = name
            severity = sev
            break

    # 2. Brute Force लॉगिन डिटेक्शन (401 या Failed password)
    if threat_type == "Normal Traffic" and ("401" in line or "Failed password" in line or "Invalid user" in line):
        failed_login_tracker[ip] = failed_login_tracker.get(ip, 0) + 1
        if failed_login_tracker[ip] >= 3:
            threat_type = "Brute-Force Attack"
            severity = "CRITICAL"
        else:
            threat_type = "Failed Auth Attempt"
            severity = "MEDIUM"

    entry = {
        "id": len(logs_db) + 1,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ip": ip,
        "status": status,
        "threat_type": threat_type,
        "severity": severity,
        "raw": line.strip(),
        "blocked": ip in blocked_ips
    }
    logs_db.insert(0, entry)
    if len(logs_db) > 200:
        logs_db.pop()
    return entry

# शुरुआती सैंपल लॉग्स लोड करें
INITIAL_LOGS = [
    '192.168.1.15 - - "GET /index.html HTTP/1.1" 200 1024',
    '45.33.32.156 - - "GET /products?id=1 OR 1=1-- HTTP/1.1" 403 512',
    '103.45.12.88 - - "POST /login HTTP/1.1" 401 Failed password for root',
    '103.45.12.88 - - "POST /login HTTP/1.1" 401 Failed password for root',
    '103.45.12.88 - - "POST /login HTTP/1.1" 401 Failed password for admin',
    '185.220.101.45 - - "GET /.env HTTP/1.1" 404 209',
]
for sample in INITIAL_LOGS:
    analyze_log_line(sample)

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    with open("../index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.get("/api/dashboard")
async def get_dashboard_data():
    total = len(logs_db)
    critical = sum(1 for l in logs_db if l["severity"] == "CRITICAL")
    high = sum(1 for l in logs_db if l["severity"] == "HIGH")
    medium = sum(1 for l in logs_db if l["severity"] == "MEDIUM")
    
    threat_counts = {}
    for l in logs_db:
        t = l["threat_type"]
        threat_counts[t] = threat_counts.get(t, 0) + 1

    return {
        "stats": {
            "total_logs": total,
            "critical_alerts": critical,
            "high_alerts": high,
            "medium_alerts": medium,
            "blocked_ips_count": len(blocked_ips)
        },
        "threat_distribution": threat_counts,
        "blocked_ips": list(blocked_ips),
        "logs": logs_db[:50]
    }

@app.post("/api/ingest")
async def ingest_log(entry: LogEntry):
    result = analyze_log_line(entry.raw_log)
    return {"message": "Log analyzed", "entry": result}

@app.post("/api/simulate")
async def simulate_traffic():
    simulated_samples = [
        f'192.168.1.{random.randint(2,99)} - - "GET /api/user/profile HTTP/1.1" 200 842',
        f'91.240.118.{random.randint(10,200)} - - "GET /search?q=<script>alert(1)</script> HTTP/1.1" 403 310',
        f'172.67.14.{random.randint(10,200)} - - "GET /../../etc/passwd HTTP/1.1" 403 190',
        '203.0.113.77 - - "POST /login HTTP/1.1" 401 Failed password for admin',
        f'198.51.100.{random.randint(10,200)} - - "GET /items?cat=1 UNION SELECT username,password FROM users HTTP/1.1" 500 412',
        f'192.168.1.{random.randint(2,99)} - - "GET /dashboard HTTP/1.1" 200 2048',
    ]
    chosen = random.choice(simulated_samples)
    entry = analyze_log_line(chosen)
    return {"entry": entry}

@app.post("/api/upload-logs")
async def upload_log_file(file: UploadFile = File(...)):
    content = await file.read()
    lines = content.decode("utf-8", errors="ignore").splitlines()
    processed = 0
    for line in lines:
        if line.strip():
            analyze_log_line(line)
            processed += 1
    return {"message": f"{processed} log entries analyzed successfully."}

@app.post("/api/toggle-block/{ip}")
async def toggle_block_ip(ip: str):
    if ip in blocked_ips:
        blocked_ips.remove(ip)
        action = "unblocked"
    else:
        blocked_ips.add(ip)
        action = "blocked"
    for log in logs_db:
        if log["ip"] == ip:
            log["blocked"] = ip in blocked_ips
    return {"ip": ip, "action": action}
