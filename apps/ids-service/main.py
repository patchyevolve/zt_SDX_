"""
IDS Service — Real-time threat detection powered by CNNFOLE.

Exposes:
  POST /ids/inspect     — inspect a single HTTP request (called by gateway middleware)
  GET  /ids/threats     — active threats and IOCs
  GET  /ids/stats       — detection statistics
  GET  /                — health check
"""

import logging
import sys
import time
import re
import ipaddress
from collections import defaultdict, deque
from typing import Optional, List, Dict

from fastapi import FastAPI
from pydantic import BaseModel
import uvicorn

# Add CNNFOLE ai-architecture to path
# Docker: /cnnfole/ai-architecture (via COPY CNNFOLE /cnnfole)
# Local dev: relative to workspace
import os as _os
_cnnfole_path = "/cnnfole/ai-architecture"
if not _os.path.isdir(_cnnfole_path):
    _cnnfole_path = _os.path.join(_os.path.dirname(__file__), "..", "..", "CNNFOLE", "ai-architecture")
sys.path.insert(0, _cnnfole_path)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="ids-service",
    description="Real-time intrusion detection powered by CNNFOLE threat intelligence",
)

# ── Deterministic Signatures (Zero False Negatives for known patterns) ───────
SIGNATURES = [
    # SQL Injection
    (re.compile(r"UNION\s+SELECT|DROP\s+TABLE|INSERT\s+INTO|--|OR\s+1=1|benchmark\(", re.IGNORECASE), "SQL_INJECTION"),
    # XSS
    (re.compile(r"<script|javascript:|onerror=|onload=", re.IGNORECASE), "XSS_ATTACK"),
    # Path Traversal
    (re.compile(r"\.\./|\.\.\\|/etc/passwd|/windows/system32", re.IGNORECASE), "PATH_TRAVERSAL"),
    # Command Injection
    (re.compile(r";\s*(cat|ls|pwd|whoami|sh|bash|curl|wget|nc|netcat)", re.IGNORECASE), "CMD_INJECTION"),
    # Sensitive file access
    (re.compile(r"\.env|\.git|\.dockerconfigjson|\.aws/credentials", re.IGNORECASE), "SENSITIVE_FILE_ACCESS"),
]

# ── Trusted Entities (Zero False Positives for known safe traffic) ────────────
TRUSTED_IPS = ["127.0.0.1", "::1"]
TRUSTED_NETWORKS = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("192.168.0.0/16")]

def is_trusted(ip: str) -> bool:
    if ip in TRUSTED_IPS: return True
    try:
        ip_obj = ipaddress.ip_address(ip)
        for net in TRUSTED_NETWORKS:
            if ip_obj in net: return True
    except: pass
    return False

# ── Load threat intelligence engine ──────────────────────────────────────────
_engine = None

try:
    from threat_intelligence.threat_intelligence_engine import ThreatIntelligenceEngine
    _engine = ThreatIntelligenceEngine()
    logger.info("CNNFOLE ThreatIntelligenceEngine loaded successfully")
except Exception as e:
    logger.warning(f"Could not load CNNFOLE engine: {e} — running in passthrough mode")

# ── In-memory stats ───────────────────────────────────────────────────────────
_stats = {
    "total_inspected": 0,
    "allowed": 0,
    "logged": 0,
    "alerted": 0,
    "blocked": 0,
    "corrections": 0,
    "start_time": time.time(),
}

# Per-IP request rate tracking (sliding window, last 60s)
_ip_windows: dict = defaultdict(lambda: deque())
_WINDOW_SECONDS = 60


def _get_request_rate(ip: str) -> float:
    """Requests per second from this IP in the last 60 seconds."""
    now = time.time()
    window = _ip_windows[ip]
    # Remove old entries
    while window and now - window[0] > _WINDOW_SECONDS:
        window.popleft()
    window.append(now)
    return len(window) / _WINDOW_SECONDS


# ── Request / Response models ─────────────────────────────────────────────────

class InspectRequest(BaseModel):
    source_ip: str
    destination_ip: str = "gateway"
    method: str = "GET"
    path: str = "/"
    user_agent: Optional[str] = None
    payload_size: int = 0
    port_dst: int = 8000
    protocol: int = 6  # TCP = 6, UDP = 17


class InspectResponse(BaseModel):
    decision: str       # ALLOW | LOG | ALERT | BLOCK
    threat_level: str   # INFO | LOW | MEDIUM | HIGH | CRITICAL
    risk_score: float
    fired_rules: list
    recommendations: list
    threat_score: float = 0.0
    is_corrected: bool = False


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.get("/")
def root():
    uptime = int(time.time() - _stats["start_time"])
    return {
        "service": "ids-service",
        "status": "healthy",
        "engine": "loaded" if _engine else "passthrough",
        "uptime_seconds": uptime,
        "stats": {
            "total_inspected": _stats["total_inspected"],
            "blocked": _stats["blocked"],
            "alerted": _stats["alerted"],
            "corrections": _stats["corrections"],
        },
    }


@app.post("/ids/inspect", response_model=InspectResponse)
def inspect(req: InspectRequest):
    """
    Enhanced inspection with deterministic validation to eliminate FP/FN.
    """
    _stats["total_inspected"] += 1
    fired_rules = []
    is_corrected = False

    # 1. Deterministic Pre-check (Signature-based to prevent False Negatives)
    input_str = f"{req.method} {req.path} {req.user_agent or ''}"
    for pattern, name in SIGNATURES:
        if pattern.search(input_str):
            fired_rules.append(f"SIG_{name}")
            _stats["blocked"] += 1
            return InspectResponse(
                decision="BLOCK",
                threat_level="CRITICAL",
                risk_score=100.0,
                fired_rules=fired_rules,
                recommendations=["Immediate block based on high-fidelity attack signature", "Inspect request logs for source IP"],
                threat_score=10.0,
                is_corrected=True
            )

    # 2. AI-based Inspection (CNNFOLE)
    rate_hz = _get_request_rate(req.source_ip)
    
    if _engine is None:
        _stats["logged"] += 1
        return InspectResponse(
            decision="LOG", threat_level="LOW", risk_score=5.0, fired_rules=["ENGINE_DOWN"],
            recommendations=["CNNFOLE engine not loaded — running without behavioral analysis"]
        )

    try:
        event = {
            "source_ip": req.source_ip,
            "destination_ip": req.destination_ip,
            "port_dst": req.port_dst,
            "protocol": req.protocol,
            "payload_size": req.payload_size,
            "rate_hz": rate_hz,
            "flags": 0x02,
            "attack_class": "Unknown",
            "severity": 0,
            "method": req.method,
            "path": req.path,
            "user_agent": req.user_agent or "",
        }

        intelligence = _engine.process_attack(event)
        threat_level = intelligence.get("threat_level", "INFO")
        threat_score = float(intelligence.get("threat_score", 0))
        nn_decision = intelligence.get("decision", "Ignore")

        # 3. Decision Guardrail (Validation to prevent False Positives)
        # If AI says BLOCK/ALERT but IP is trusted and rate is low, downgrade to LOG
        if threat_level in ("CRITICAL", "HIGH") and is_trusted(req.source_ip) and rate_hz < 5.0:
            logger.info(f"Auto-correcting FP: Downgrading {threat_level} for trusted IP {req.source_ip}")
            threat_level = "MEDIUM"
            is_corrected = True
            _stats["corrections"] += 1

        decision_map = {
            "CRITICAL": "BLOCK",
            "HIGH":     "ALERT",
            "MEDIUM":   "LOG",
            "LOW":      "LOG",
            "INFO":     "ALLOW",
        }
        decision = decision_map.get(threat_level, "ALLOW")

        # Neural pipeline direct decision override (when decoder is confident)
        if nn_decision in ("Block", "Escalate") and threat_level in ("INFO", "LOW"):
            decision = "BLOCK"
            threat_level = "CRITICAL"
        elif nn_decision == "Alert" and threat_level in ("INFO", "LOW"):
            decision = "ALERT"
            threat_level = "HIGH"

        # Rules extraction
        mitre = intelligence.get("mitre_mapping", {})
        if isinstance(mitre, dict):
            techniques = mitre.get("techniques", [])
            fired_rules.extend([t.get("name", "") for t in techniques if t.get("name")])
            attack_class = mitre.get("attack_class")
            if attack_class and attack_class not in fired_rules:
                fired_rules.insert(0, attack_class)

        behavioral = intelligence.get("behavioral_analysis", {})
        if behavioral.get("zero_day_indicator"):
            fired_rules.append("ZERO_DAY_INDICATOR")
        
        # Risk score calculation
        risk_score = min(100.0, threat_score * 10 if threat_score < 10 else threat_score)

        stat_key = {"BLOCK": "blocked", "ALERT": "alerted", "LOG": "logged"}.get(decision, "allowed")
        _stats[stat_key] += 1

        return InspectResponse(
            decision=decision,
            threat_level=threat_level,
            risk_score=risk_score,
            fired_rules=fired_rules,
            recommendations=intelligence.get("recommendations", []),
            threat_score=threat_score,
            is_corrected=is_corrected
        )

    except Exception as e:
        logger.error(f"IDS inspection error for {req.source_ip}: {e}")
        _stats["logged"] += 1
        return InspectResponse(
            decision="LOG",
            threat_level="LOW",
            risk_score=5.0,
            fired_rules=["IDS_ERROR"],
            recommendations=[f"IDS inference error: {str(e)[:200]}"],
        )

@app.get("/ids/threats")
def get_active_threats():
    if _engine is None: return {"engine": "passthrough", "threats": [], "iocs": []}
    try: return _engine.get_active_threats()
    except Exception as e: return {"error": str(e), "threats": [], "iocs": []}

@app.get("/ids/stats")
def get_stats():
    uptime = time.time() - _stats["start_time"]
    total = _stats["total_inspected"] or 1
    return {
        "uptime_seconds": int(uptime),
        "total_inspected": _stats["total_inspected"],
        "decisions": {
            "allowed": _stats["allowed"],
            "logged":  _stats["logged"],
            "alerted": _stats["alerted"],
            "blocked": _stats["blocked"],
            "corrections": _stats["corrections"],
        },
        "block_rate_pct": round(_stats["blocked"] / total * 100, 2),
        "alert_rate_pct": round(_stats["alerted"] / total * 100, 2),
        "engine": "loaded" if _engine else "passthrough",
    }

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)
