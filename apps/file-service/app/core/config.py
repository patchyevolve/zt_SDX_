import os


def required(key: str) -> str:
    value = os.getenv(key)
    if value is None:
        raise RuntimeError(f"Missing env var: {key}")
    return value


class Settings:
    PROJECT_NAME = required("PROJECT_NAME")
    ENVIRONMENT = required("ENVIRONMENT")

    POSTGRES_HOST = required("POSTGRES_HOST")
    POSTGRES_PORT = int(required("POSTGRES_PORT"))
    POSTGRES_DB = required("POSTGRES_DB")
    POSTGRES_USER = required("POSTGRES_USER")
    POSTGRES_PASSWORD = required("POSTGRES_PASSWORD")

    REDIS_HOST = required("REDIS_HOST")
    REDIS_PORT = int(required("REDIS_PORT"))

    MINIO_HOST = required("MINIO_HOST")
    MINIO_PORT = int(required("MINIO_PORT"))
    MINIO_ROOT_USER = required("MINIO_ROOT_USER")
    MINIO_ROOT_PASSWORD = required("MINIO_ROOT_PASSWORD")
    MINIO_BUCKET = required("MINIO_BUCKET")

    AUTH_URL = required("AUTH_URL")
    POLICY_URL = required("POLICY_URL")
    FILE_URL = required("FILE_URL")
    AUDIT_URL = required("AUDIT_URL")
    RISK_URL = required("RISK_URL")
    WORKER_URL = required("WORKER_URL")

    JWT_SECRET = required("JWT_SECRET")
    JWT_ALGORITHM = required("JWT_ALGORITHM")

    # Key Encryption Key for envelope encryption
    # 64 hex chars = 32 bytes = AES-256
    FILE_KEK = os.getenv("FILE_KEK")

    # Upload constraints — read from env, with safe defaults
    MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "10240"))  # 10GB default
    ALLOWED_FILE_TYPES = os.getenv(
        "ALLOWED_FILE_TYPES",
        "pdf,docx,xlsx,png,jpg,txt,csv,zip,mp4,mp3,pptx"
    ).split(",")


settings = Settings()