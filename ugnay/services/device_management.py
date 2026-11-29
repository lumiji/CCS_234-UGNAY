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
        return self.store.update_device(identifier, normalized, actor)

    def forget(self, identifier, actor):
        self.store.forget_device(identifier, actor)
