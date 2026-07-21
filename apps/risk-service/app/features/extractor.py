from app.core.enums import EventType
from app.features.schemas import TelemetryEvent, FeatureVector
from app.features.store import FeatureStore


class FeatureExtractor:

    def __init__(self, store: FeatureStore):
        self.store = store

    async def extract(self, event: TelemetryEvent) -> FeatureVector:
        vector = await self.store.get(event.user_id)
        vector = self._apply_event(vector, event)
        return vector

    def _apply_event(self, vector: FeatureVector, event: TelemetryEvent) -> FeatureVector:
        data = vector.model_dump()
        increments: dict[str, int] = {}
        resets: dict[str, int] = {}

        if event.event == EventType.LOGIN_FAILED:
            increments["failed_logins_1h"] = 1
            increments["failed_logins_24h"] = 1
            data["failed_logins_1h"] += 1
            data["failed_logins_24h"] += 1

        elif event.event == EventType.OTP_FAILED:
            increments["failed_logins_1h"] = 1
            data["failed_logins_1h"] += 1

        elif event.event == EventType.NEW_DEVICE_LOGIN:
            data["new_device"] = 1
            if event.device_trust is not None:
                data["device_trust"] = event.device_trust
            if event.geo_distance_km is not None:
                data["geo_distance_km"] = event.geo_distance_km

        elif event.event == EventType.LOGIN_SUCCESS:
            resets["failed_logins_1h"] = 0
            data["failed_logins_1h"] = 0
            if event.device_trust is not None:
                data["device_trust"] = event.device_trust
            if event.geo_distance_km is not None:
                data["geo_distance_km"] = event.geo_distance_km

        elif event.event == EventType.FILE_DOWNLOAD:
            increments["rapid_download_count"] = 1
            data["rapid_download_count"] += 1
            if event.sensitivity == "SECRET":
                increments["secret_file_accesses"] = 1
                data["secret_file_accesses"] += 1

        elif event.event == EventType.FILE_UPLOAD:
            increments["rapid_download_count"] = 1
            data["rapid_download_count"] += 1
            if event.sensitivity == "SECRET":
                increments["secret_file_accesses"] = 1
                data["secret_file_accesses"] += 1

        elif event.event == EventType.SHARE_CREATED:
            increments["rapid_download_count"] = 1
            data["rapid_download_count"] += 1

        elif event.event == EventType.POLICY_DENY:
            increments["denied_attempts"] = 1
            data["denied_attempts"] += 1

        elif event.event == EventType.MFA_ESCALATED:
            increments["denied_attempts"] = 1
            data["denied_attempts"] += 1

        if event.is_vpn:
            data["device_trust"] = min(data["device_trust"], 70)
        if event.is_tor:
            data["device_trust"] = min(data["device_trust"], 20)
        if event.is_vm:
            data["device_trust"] = min(data["device_trust"], 50)
        if event.is_rooted:
            data["device_trust"] = min(data["device_trust"], 40)
        if event.is_new_fingerprint:
            data["new_device"] = 1
            data["device_trust"] = min(data["device_trust"], 60)

        self.store.apply_counter_updates(event.user_id, increments, resets)

        return FeatureVector(**data)
