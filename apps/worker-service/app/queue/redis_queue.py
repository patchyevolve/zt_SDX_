import os
import socket

import redis

from app.core.config import settings


client = redis.Redis(
    host=settings.REDIS_HOST,
    port=int(settings.REDIS_PORT),
    decode_responses=True,
)

STREAM = "file_jobs_stream"
DLQ = "file_jobs_stream:dlq"
GROUP = "dlp-workers"
CONSUMER = f"{socket.gethostname()}-{os.getpid()}"
MAX_RETRIES = 3

try:
    client.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
except redis.ResponseError as e:
    if "BUSYGROUP" not in str(e):
        raise


def enqueue(job: dict):
    client.xadd(STREAM, job, maxlen=10000)


def dequeue(timeout_ms: int = 5000):
    result = client.xreadgroup(GROUP, CONSUMER, {STREAM: ">"}, count=1, block=timeout_ms)
    if not result:
        return None, None
    _, messages = result[0]
    if not messages:
        return None, None
    msg_id, msg_data = messages[0]
    return msg_id, msg_data


def ack(msg_id: str):
    client.xack(STREAM, GROUP, msg_id)


def nack(msg_id: str):
    pending = client.xpending_range(STREAM, GROUP, min=msg_id, max=msg_id, count=1)
    delivery_count = pending[0]["delivery_count"] if pending else 1
    if delivery_count >= MAX_RETRIES:
        client.xadd(DLQ, {"original_msg_id": msg_id, "delivery_count": delivery_count}, maxlen=10000)
        ack(msg_id)


def claim_pending():
    claimed = client.xautoclaim(STREAM, GROUP, CONSUMER, min_idle_time=60000, count=10)
    return claimed[1] if claimed and len(claimed) > 1 else []
