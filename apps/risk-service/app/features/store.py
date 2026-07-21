import json
from typing import Optional, cast

from sqlalchemy.orm import Session

from app.core.cache import rdb
from app.features.schemas import FeatureVector
from app.models.risk_feature import RiskFeature


FEATURE_TTL_SECONDS = 3600

COUNTER_FIELDS = frozenset({
    "failed_logins_1h",
    "failed_logins_24h",
    "rapid_download_count",
    "secret_file_accesses",
    "denied_attempts",
})


def _state_key(user_id: str) -> str:
    return f"features:{user_id}"


def _counters_key(user_id: str) -> str:
    return f"features:{user_id}:counters"


class FeatureStore:

    def __init__(self, db: Session):
        self.db = db

    async def get(self, user_id: str) -> FeatureVector:
        raw_state = cast(Optional[str], rdb.get(_state_key(user_id)))
        if raw_state:
            state = json.loads(raw_state)
        else:
            row = (
                self.db.query(RiskFeature)
                .filter(RiskFeature.user_id == user_id)
                .order_by(RiskFeature.created_at.desc())
                .first()
            )
            if row:
                state = {
                    "new_device": bool(cast(bool, row.new_device)),
                    "geo_distance_km": float(cast(float, row.geo_distance_km) or 0),
                    "device_trust": float(cast(float, row.device_trust) or 0),
                }
                rdb.setex(_state_key(user_id), FEATURE_TTL_SECONDS, json.dumps(state))
            else:
                state = {}

        data = {f: 0.0 for f in COUNTER_FIELDS}
        data.update(state)

        raw_counters = rdb.hgetall(_counters_key(user_id))
        if raw_counters:
            for field, val in raw_counters.items():
                if field in COUNTER_FIELDS:
                    data[field] = float(cast(str, val))

        return FeatureVector(**data)

    async def save(self, user_id: str, vector: FeatureVector, final_score: float = 0.0):
        state = {k: v for k, v in vector.model_dump().items() if k not in COUNTER_FIELDS}
        rdb.setex(_state_key(user_id), FEATURE_TTL_SECONDS, json.dumps(state))
        rdb.expire(_counters_key(user_id), FEATURE_TTL_SECONDS)

        row = RiskFeature(
            user_id=user_id,
            failed_logins_1h=vector.failed_logins_1h,
            failed_logins_24h=vector.failed_logins_24h,
            new_device=vector.new_device,
            geo_distance_km=vector.geo_distance_km,
            rapid_download_count=vector.rapid_download_count,
            secret_file_accesses=vector.secret_file_accesses,
            denied_attempts=vector.denied_attempts,
            device_trust=vector.device_trust,
            final_score=final_score,
        )
        self.db.add(row)
        self.db.commit()

    async def apply_counter_updates(
        self,
        user_id: str,
        increments: dict[str, int],
        resets: dict[str, int],
    ):
        pipe = rdb.pipeline()
        for field, delta in increments.items():
            if delta != 0:
                pipe.hincrby(_counters_key(user_id), field, delta)
        for field, value in resets.items():
            pipe.hset(_counters_key(user_id), field, str(value))
        if increments or resets:
            pipe.expire(_counters_key(user_id), FEATURE_TTL_SECONDS)
        pipe.execute()

    async def clear(self, user_id: str):
        rdb.delete(_state_key(user_id))
        rdb.delete(_counters_key(user_id))
