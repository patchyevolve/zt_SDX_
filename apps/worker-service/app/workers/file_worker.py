import logging
import time

from app.clients.alert_client import create_alert
from app.clients.audit_client import log
from app.clients.file_client import get_file_content, update_risk
from app.clients.risk_client import score_file_event
from app.queue.redis_queue import (
    ack,
    claim_pending,
    dequeue,
    nack,
)
from app.workers.scanner import scan_content

logger = logging.getLogger(__name__)


def process_job(job: dict):
    file_id = job["file_id"]
    owner_id = job["owner_id"]
    filename = job.get("filename", "")
    stored_name = job.get("stored_name", "")
    mime_type = job.get("mime_type", "")
    sensitivity = job.get("sensitivity", "INTERNAL")

    logger.info(f"Processing job: file_id={file_id} owner_id={owner_id} filename={filename} sensitivity={sensitivity}")

    dlp_clean = True
    dlp_matches = []

    binary_extensions = [
        ".mp4", ".mp3", ".avi", ".mov", ".mkv", ".wav", ".flv", ".wmv",
        ".pptx", ".docx", ".xlsx", ".zip", ".tar", ".gz", ".7z",
        ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".exe", ".bin",
    ]
    is_binary = (
        any(filename.lower().endswith(ext) for ext in binary_extensions) or
        (mime_type and (
            mime_type.startswith("video/") or
            mime_type.startswith("audio/") or
            mime_type.startswith("image/") or
            mime_type == "application/pdf" or
            mime_type == "application/zip" or
            "officedocument" in mime_type.lower()
        ))
    )

    try:
        content = get_file_content(stored_name)
        if content:
            if is_binary and len(content) > 5 * 1024 * 1024:
                logger.info(f"Skipping DLP text scan for large binary/complex file: {filename}")
            else:
                try:
                    text = content.decode("utf-8", errors="ignore")
                except Exception:
                    text = ""
                dlp_clean, dlp_matches = scan_content(text)
    except Exception as e:
        logger.warning(f"DLP scan failed: {e} — treating as clean")

    risk_result = score_file_event(
        user_id=owner_id,
        file_id=file_id,
        event="FILE_UPLOAD",
        sensitivity=sensitivity,
    )
    score = risk_result.get("risk_score", 0)

    SENSITIVITY_BASE = {
        "PUBLIC": 5,
        "INTERNAL": 10,
        "CONFIDENTIAL": 25,
        "SECRET": 50,
    }

    if not dlp_clean:
        final_status = "QUARANTINED"
        final_score = min(score + 60, 100)
        logger.warning(f"DLP matches found for file_id={file_id}: {dlp_matches}")
    elif score >= 80:
        final_status = "QUARANTINED"
        final_score = score
    else:
        final_status = "ACTIVE"
        final_score = max(score, SENSITIVITY_BASE.get(sensitivity, 10))

    updated = update_risk(file_id=file_id, risk_score=int(final_score), status=final_status)
    logger.info(f"File updated: {updated}")

    log(
        actor=owner_id,
        action="SCAN_COMPLETE",
        resource=file_id,
        result=final_status,
    )

    if final_status == "QUARANTINED":
        reason = "DLP_MATCH" if not dlp_clean else "HIGH_RISK_SCORE"
        alert = create_alert(
            actor=owner_id,
            severity="HIGH",
            score_delta=int(final_score),
            details=f"file_id={file_id} reason={reason} risk_score={final_score} sensitivity={sensitivity}",
        )
        logger.info(f"Alert created: {alert}")


def run():
    logger.info("Worker started — polling Redis stream")

    pending = claim_pending()
    if pending:
        logger.info(f"Claimed {len(pending)} pending jobs from crashed workers")
        for msg_id, msg_data in pending:
            try:
                process_job(msg_data)
                ack(msg_id)
            except Exception as e:
                logger.error(f"Pending job failed: {e} — msg_id={msg_id}")
                nack(msg_id)

    while True:
        try:
            msg_id, msg_data = dequeue()

            if msg_id is None:
                continue

            try:
                process_job(msg_data)
                ack(msg_id)
            except Exception as e:
                logger.error(f"Job failed: {e} — msg_id={msg_id} job={msg_data}")
                nack(msg_id)
        except Exception as e:
            logger.exception(f"Dequeue error: {e}")
            time.sleep(5)
