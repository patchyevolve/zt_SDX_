import redis

from app.core.config import settings


client = redis.Redis(
    host=settings.REDIS_HOST,
    port=int(settings.REDIS_PORT),
    decode_responses=True,
)

STREAM = "file_jobs_stream"
MAXLEN = 10000


def enqueue(job: dict):
    client.xadd(STREAM, job, maxlen=MAXLEN)
