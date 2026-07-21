import io
import pickle
import logging
from datetime import datetime, timezone

import numpy as np
import boto3
from sklearn.ensemble import IsolationForest
from sqlalchemy.orm import Session

from app.core.cache import rdb
from app.core.config import settings
from app.models.risk_feature import RiskFeature
from app.scoring.ml_model import ml_model, FEATURE_ORDER

logger = logging.getLogger(__name__)

MODEL_KEY_PREFIX = "models/isolation_forest"
MIN_SAMPLES = 100
MODEL_VERSION_KEY = "ml:model_version"


def _get_minio_client():
    return boto3.client(
        "s3",
        endpoint_url=f"http://{settings.MINIO_HOST}:{settings.MINIO_PORT}",
        aws_access_key_id=settings.MINIO_ROOT_USER,
        aws_secret_access_key=settings.MINIO_ROOT_PASSWORD,
    )


def _next_model_version() -> int:
    """Atomically increment and return the next model version via Redis."""
    return rdb.incr(MODEL_VERSION_KEY)


def _current_model_version() -> int:
    val = rdb.get(MODEL_VERSION_KEY)
    return int(val) if val else 0


def _model_key(version: int) -> str:
    return f"{MODEL_KEY_PREFIX}_v{version}.pkl"


class ModelTrainer:
    """
    Pulls historical feature vectors from Postgres,
    trains an IsolationForest model,
    saves it to MinIO,
    then hot-reloads it into the in-process ml_model singleton.

    IsolationForest is unsupervised — it learns what "normal" looks like
    from the bulk of your data, then flags outliers. No labels needed.
    """

    def __init__(self, db: Session):
        self.db = db
        self.minio = _get_minio_client()

    def train(self) -> dict:
        """
        Full retrain cycle. Returns a status dict.
        """
        rows = self.db.query(RiskFeature).order_by(RiskFeature.created_at.desc()).all()

        if len(rows) < MIN_SAMPLES:
            logger.warning(f"Not enough data to train ({len(rows)} rows, need {MIN_SAMPLES})")
            return {
                "status": "skipped",
                "reason": f"need {MIN_SAMPLES} samples, have {len(rows)}"
            }

        X = np.array([
            [getattr(row, f) for f in FEATURE_ORDER]
            for row in rows
        ], dtype=float)

        logger.info(f"Training IsolationForest on {X.shape[0]} samples...")

        model = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42,
            n_jobs=-1,
        )
        model.fit(X)

        version = _next_model_version()
        key = _model_key(version)

        model_bytes = pickle.dumps(model)
        self.minio.put_object(
            Bucket=settings.MINIO_BUCKET,
            Key=key,
            Body=io.BytesIO(model_bytes),
            ContentLength=len(model_bytes),
        )
        logger.info(f"Model v{version} saved to MinIO: {settings.MINIO_BUCKET}/{key}")

        old_ready = ml_model.is_ready()
        ml_model.load(model_bytes)
        new_ready = ml_model.is_ready()

        return {
            "status": "success",
            "version": version,
            "samples_used": X.shape[0],
            "model_key": key,
            "training_time": datetime.now(timezone.utc).isoformat(),
            "model_reloaded": new_ready,
        }

    def load_latest(self):
        """
        Called at service startup — loads the most recently trained model from MinIO
        so we don't start blind after a restart.
        """
        version = _current_model_version()
        if version == 0:
            logger.info("No model version found in Redis (will use rules only)")
            return

        key = _model_key(version)
        try:
            obj = self.minio.get_object(Bucket=settings.MINIO_BUCKET, Key=key)
            model_bytes = obj["Body"].read()
            ml_model.load(model_bytes)
            logger.info(f"Loaded ML model v{version} from MinIO on startup")
        except Exception as e:
            logger.warning(f"Could not load model v{version} from MinIO: {e}")
