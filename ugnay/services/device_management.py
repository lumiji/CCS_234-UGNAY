"""Device-management policy separate from SQLite persistence."""

from ..repositories.auth import AuthError


class DeviceTrustPolicy:
    """Validates and normalizes administrator recognition decisions."""

    ALLOWED_FIELDS = frozenset({"label", "trust"})
    ALLOWED_TRUST = frozenset({"trusted", "review", "flagged"})

    def normalize_changes(self, changes):
        if not isinstance(changes, dict) or not changes or set(changes) - self.ALLOWED_FIELDS:
            raise AuthError("Choose a device label or trust status.")

        normalized = dict(changes)
        if "label" in normalized:
            label = normalized["label"]
            if (not isinstance(label, str) or len(label.strip()) > 64
                    or any(ord(character) < 32 for character in label)):
                raise AuthError("Device labels must be at most 64 characters without control characters.")
            normalized["label"] = label.strip()
        if "trust" in normalized and normalized["trust"] not in self.ALLOWED_TRUST:
            raise AuthError("Trust must be trusted, review, or flagged.")
        return normalized


class DeviceManagementService:
    """Applies device-recognition policy using a dashboard repository."""

    def __init__(self, store, policy=None):
        self.store = store
        self.policy = policy or DeviceTrustPolicy()

    def update(self, identifier, changes, actor):
        normalized = self.policy.normalize_changes(changes)
        current = self.store.device_management_record(identifier)
        if current["forgotten_at"]:
            raise AuthError("This device was forgotten. Run a scan to rediscover it.", 409)

        changed = {field: value for field, value in normalized.items() if value != current[field]}
        if not changed:
            return self.store.get_device(identifier)

        name = current["label"] or current["hostname"] or current["ip_address"]
        activities = []
        for field, value in changed.items():
            if field == "label":
                message = f"Device label updated: {value or current['ip_address']}"
            else:
                message = f"{name} marked {value}"
            activities.append((f"device_{field}", message, actor))
        return self.store.save_device_changes(identifier, changed, activities)

    def forget(self, identifier, actor):
        current = self.store.device_management_record(identifier)
        if current["forgotten_at"]:
            raise AuthError("This device is already forgotten.", 409)
        self.store.archive_device(identifier, actor)
