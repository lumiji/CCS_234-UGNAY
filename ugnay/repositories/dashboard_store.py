
"""Persistent discovery snapshots, administrator trust decisions,
device identification, and network measurements.

Device recognition is scoped to subnet and IP, enriched with
available MAC address and adapter information.

MAC addresses provide identification clues but do not establish
physical identity, ownership, or network topology.

Trust is an administrator-assigned recognition label.
"""

from datetime import datetime, timezone
import json

from .auth import AuthError


def timestamp(value=None):
    value = value or datetime.now(timezone.utc)
    return value.astimezone().isoformat()


class DashboardStore:

    def __init__(self, auth):
        self.auth = auth
        self._migrate_device_schema()

    # ==================================================
    # DATABASE MIGRATION
    # ==================================================

    def _migrate_device_schema(self):
        """Add identification columns to existing databases
        without deleting accounts or historical records.
        """

        columns = {
            "mac_address": "TEXT",
            "vendor": "TEXT",
            "kind": "TEXT NOT NULL DEFAULT 'unknown'",
            "is_local_device": (
                "INTEGER NOT NULL DEFAULT 0 "
                "CHECK (is_local_device IN (0, 1))"
            ),
            "is_gateway": (
                "INTEGER NOT NULL DEFAULT 0 "
                "CHECK (is_gateway IN (0, 1))"
            ),
            "is_locally_administered": (
                "INTEGER CHECK "
                "(is_locally_administered IN (0, 1) "
                "OR is_locally_administered IS NULL)"
            ),
            "identification_source": "TEXT",
        }

        with self.auth.connect() as db:
            db.execute("BEGIN IMMEDIATE")

            existing_columns = {
                row["name"]
                for row in db.execute(
                    "PRAGMA table_info(discovered_devices)"
                )
            }

            for column, definition in columns.items():
                if column not in existing_columns:
                    db.execute(
                        f"ALTER TABLE discovered_devices "
                        f"ADD COLUMN {column} {definition}"
                    )

            db.execute("""
                CREATE INDEX IF NOT EXISTS discovered_devices_mac
                ON discovered_devices(subnet, mac_address)
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS device_whitelist (
                    mac_address TEXT PRIMARY KEY,
                    added_at TEXT NOT NULL,
                    added_by TEXT NOT NULL
                )
            """)
            db.execute("""
                INSERT OR IGNORE INTO device_whitelist
                    (mac_address, added_at, added_by)
                SELECT UPPER(mac_address), MIN(first_seen),
                       'Existing administrator trust'
                FROM discovered_devices
                WHERE trust='trusted' AND mac_address IS NOT NULL
                AND TRIM(mac_address) != ''
                GROUP BY UPPER(mac_address)
            """)

    # ==================================================
    # DEVICE DISPLAY NAME
    # ==================================================

    @staticmethod
    def _device_name(device):
        """Build a meaningful display name using
        available device identification information.
        """

        if device.get("label"):
            return device["label"]

        if device.get("is_local_device"):
            return device.get("hostname") or "This computer"

        if device.get("is_gateway"):
            return "Default gateway"

        if device.get("hostname"):
            return device["hostname"]

        if device.get("vendor"):
            return f"{device['vendor']} device"

        if device.get("mac_address"):
            suffix = device["mac_address"][-5:]
            return f"Unknown device ({suffix})"

        return "Unknown device"

    @staticmethod
    def _format_device_metadata(device):
        """Normalize SQLite integer flags into JSON-friendly
        Boolean values.
        """

        device["is_local_device"] = bool(
            device.get("is_local_device", False)
        )

        device["is_gateway"] = bool(
            device.get("is_gateway", False)
        )

        locally_administered = device.get(
            "is_locally_administered"
        )

        device["is_locally_administered"] = (
            bool(locally_administered)
            if locally_administered is not None
            else None
        )

        return device

    # ==================================================
    # NETWORK ACTIVITY
    # ==================================================

    @staticmethod
    def _activity(
        db,
        kind,
        message,
        actor=None,
        device_id=None,
    ):
        db.execute(
            """
            INSERT INTO network_activity
                (at, kind, message, actor, device_id)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                timestamp(),
                kind,
                message,
                actor,
                device_id,
            ),
        )

        db.execute("""
            DELETE FROM network_activity
            WHERE id NOT IN (
                SELECT id
                FROM network_activity
                ORDER BY id DESC
                LIMIT 1000
            )
        """)

    def activity(
        self,
        kind,
        message,
        actor=None,
        device_id=None,
    ):
        with self.auth.connect() as db:
            self._activity(
                db,
                kind,
                message,
                actor,
                device_id,
            )

    # ==================================================
    # SAVE NETWORK DISCOVERY
    # ==================================================

    def save_scan(self, result, actor):

        at = timestamp(result.scanned_at)
        subnet = result.network.subnet

        with self.auth.connect() as db:
            db.execute("BEGIN IMMEDIATE")

            previous = db.execute(
                """
                SELECT snapshot
                FROM network_scans
                WHERE subnet=?
                ORDER BY id DESC
                LIMIT 1
                """,
                (subnet,),
            ).fetchone()

            previous_ids = (
                set(json.loads(previous[0])["device_ids"])
                if previous
                else set()
            )

            device_ids = []

            for device in result.devices:

                existing = db.execute(
                    """
                    SELECT
                        d.id,
                        d.mac_address,
                        d.label,
                        d.trust,
                        s.forgotten_at
                    FROM discovered_devices d
                    LEFT JOIN device_security s
                        ON s.device_id=d.id
                    WHERE d.subnet=?
                    AND d.ip_address=?
                    """,
                    (
                        subnet,
                        device.ip_address,
                    ),
                ).fetchone()

                mac_address = getattr(
                    device,
                    "mac_address",
                    None,
                )

                vendor = getattr(
                    device,
                    "vendor",
                    None,
                )

                kind = getattr(
                    device,
                    "kind",
                    "unknown",
                )

                is_local_device = int(
                    bool(
                        getattr(
                            device,
                            "is_local_device",
                            False,
                        )
                    )
                )

                is_gateway = int(
                    bool(
                        getattr(
                            device,
                            "is_gateway",
                            False,
                        )
                    )
                )

                locally_administered = getattr(
                    device,
                    "is_locally_administered",
                    None,
                )

                if locally_administered is not None:
                    locally_administered = int(
                        bool(locally_administered)
                    )

                identification_source = getattr(
                    device,
                    "identification_source",
                    None,
                )

                last_seen = (
                    timestamp(device.last_seen)
                    if device.last_seen
                    else at
                )

                # A different observed MAC at an existing IP
                # may indicate IP reassignment or a changed
                # network interface.
                identity_changed = bool(
                    existing
                    and existing["mac_address"]
                    and mac_address
                    and existing["mac_address"].upper()
                    != mac_address.upper()
                )
                is_whitelisted = bool(
                    mac_address
                    and db.execute(
                        "SELECT 1 FROM device_whitelist WHERE mac_address=?",
                        (mac_address.upper(),),
                    ).fetchone()
                )

                # Store the latest observed metadata.
                # Missing values remain unknown rather than
                # being presented as fresh observations.

                db.execute(
                    """
                    INSERT INTO discovered_devices (
                        subnet,
                        ip_address,
                        hostname,
                        first_seen,
                        last_seen,
                        mac_address,
                        vendor,
                        kind,
                        is_local_device,
                        is_gateway,
                        is_locally_administered,
                        identification_source
                    )
                    VALUES (
                        ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?
                    )
                    ON CONFLICT(subnet, ip_address)
                    DO UPDATE SET
                        hostname=excluded.hostname,
                        last_seen=excluded.last_seen,
                        mac_address=excluded.mac_address,
                        vendor=excluded.vendor,
                        kind=excluded.kind,
                        is_local_device=excluded.is_local_device,
                        is_gateway=excluded.is_gateway,
                        is_locally_administered=
                            excluded.is_locally_administered,
                        identification_source=
                            excluded.identification_source
                    """,
                    (
                        subnet,
                        device.ip_address,
                        device.hostname,
                        at,
                        last_seen,
                        mac_address,
                        vendor,
                        kind,
                        is_local_device,
                        is_gateway,
                        locally_administered,
                        identification_source,
                    ),
                )

                identifier = db.execute(
                    """
                    SELECT id
                    FROM discovered_devices
                    WHERE subnet=?
                    AND ip_address=?
                    """,
                    (
                        subnet,
                        device.ip_address,
                    ),
                ).fetchone()[0]

                device_ids.append(identifier)

                name = self._device_name({
                    "hostname": device.hostname,
                    "vendor": vendor,
                    "mac_address": mac_address,
                    "is_local_device": is_local_device,
                    "is_gateway": is_gateway,
                })

                # Previously forgotten devices must
                # be reviewed again after rediscovery.

                if existing and existing["forgotten_at"]:

                    db.execute(
                        """
                        UPDATE discovered_devices
                        SET
                            label='',
                            trust='review',
                            first_seen=?
                        WHERE id=?
                        """,
                        (at, identifier),
                    )

                    db.execute(
                        """
                        UPDATE device_security
                        SET
                            flagged_at=NULL,
                            forgotten_at=NULL
                        WHERE device_id=?
                        """,
                        (identifier,),
                    )

                    self._activity(
                        db,
                        "device_rediscovered",
                        f"Forgotten device rediscovered: {name}",
                        actor,
                        identifier,
                    )

                # Do not automatically transfer an existing
                # trust decision to a different observed MAC.

                elif identity_changed:

                    db.execute(
                        """
                        UPDATE discovered_devices
                        SET
                            label='',
                            trust='review',
                            first_seen=?
                        WHERE id=?
                        """,
                        (at, identifier),
                    )

                    db.execute(
                        """
                        UPDATE device_security
                        SET flagged_at=NULL
                        WHERE device_id=?
                        """,
                        (identifier,),
                    )

                    self._activity(
                        db,
                        "device_identity_changed",
                        (
                            f"MAC address changed at "
                            f"{device.ip_address}. "
                            f"Previous recognition cleared; "
                            f"administrator review required."
                        ),
                        actor,
                        identifier,
                    )

                elif existing is None:

                    self._activity(
                        db,
                        "device_new",
                        f"New device detected: {name}",
                        actor,
                        identifier,
                    )

                elif identifier not in previous_ids:

                    self._activity(
                        db,
                        "device_returned",
                        f"Device responded again: {name}",
                        actor,
                        identifier,
                    )

                # An explicit MAC whitelist follows the device across IP
                # changes. Forgotten records remain in review until they are
                # explicitly added to the whitelist again.
                if is_whitelisted and not (
                    existing and existing["forgotten_at"]
                ):
                    db.execute(
                        "UPDATE discovered_devices SET trust='trusted' WHERE id=?",
                        (identifier,),
                    )
                    db.execute(
                        """
                        INSERT INTO device_security (device_id, flagged_at)
                        VALUES (?, NULL)
                        ON CONFLICT(device_id)
                        DO UPDATE SET flagged_at=NULL
                        """,
                        (identifier,),
                    )

            # Detect devices that did not respond
            # during the latest scan.

            for identifier in previous_ids - set(device_ids):

                row = db.execute(
                    """
                    SELECT d.*
                    FROM discovered_devices d
                    LEFT JOIN device_security s
                        ON s.device_id=d.id
                    WHERE d.id=?
                    AND s.forgotten_at IS NULL
                    """,
                    (identifier,),
                ).fetchone()

                if not row:
                    continue

                name = self._device_name(dict(row))

                self._activity(
                    db,
                    "device_absent",
                    f"No longer responding in scan: {name}",
                    actor,
                    identifier,
                )

            # Preserve network information and
            # historical scan membership.

            snapshot = {
                "network": {
                    "local_ip": result.network.local_ip,
                    "subnet": subnet,
                    "interface_index": getattr(
                        result.network,
                        "interface_index",
                        None,
                    ),
                    "interface_alias": getattr(
                        result.network,
                        "interface_alias",
                        None,
                    ),
                    "mac_address": getattr(
                        result.network,
                        "mac_address",
                        None,
                    ),
                    "gateway_addresses": list(
                        getattr(
                            result.network,
                            "gateway_addresses",
                            (),
                        )
                    ),
                },
                "device_ids": device_ids,
                "scanned_at": at,
            }

            db.execute(
                """
                INSERT INTO network_scans
                    (scanned_at, subnet, snapshot)
                VALUES (?, ?, ?)
                """,
                (
                    at,
                    subnet,
                    json.dumps(snapshot),
                ),
            )

            self._activity(
                db,
                "scan_completed",
                (
                    f"Scan completed · "
                    f"{len(device_ids)} responding devices"
                ),
                actor,
            )

            db.execute("""
                DELETE FROM network_scans
                WHERE id NOT IN (
                    SELECT id
                    FROM network_scans
                    ORDER BY id DESC
                    LIMIT 100
                )
            """)

    # ==================================================
    # DEVICE SERIALIZATION
    # ==================================================

    @staticmethod
    def _device(db, row):

        device = dict(row)

        latest = db.execute(
            """
            SELECT result
            FROM device_ping_tests
            WHERE device_id=?
            AND julianday(tested_at)>=julianday(?)
            ORDER BY id DESC
            LIMIT 1
            """,
            (
                device["id"],
                device["first_seen"],
            ),
        ).fetchone()

        device["ping"] = (
            json.loads(latest[0])
            if latest
            else None
        )

        device["name"] = DashboardStore._device_name(
            device
        )

        device["status"] = (
            device["ping"]["status"]
            if latest
            else "Not tested"
        )

        device["parent_id"] = (
            f"subnet:{device['subnet']}"
        )

        return DashboardStore._format_device_metadata(
            device
        )

    # ==================================================
    # DASHBOARD SNAPSHOT
    # ==================================================

    def snapshot(self):

        with self.auth.connect() as db:

            scan = db.execute("""
                SELECT snapshot
                FROM network_scans
                ORDER BY id DESC
                LIMIT 1
            """).fetchone()

            saved = (
                json.loads(scan[0])
                if scan
                else {
                    "network": None,
                    "device_ids": [],
                    "scanned_at": None,
                }
            )

            devices = []

            for identifier in saved["device_ids"]:

                row = db.execute(
                    """
                    SELECT d.*
                    FROM discovered_devices d
                    LEFT JOIN device_security s
                        ON s.device_id=d.id
                    WHERE d.id=?
                    AND s.forgotten_at IS NULL
                    """,
                    (identifier,),
                ).fetchone()

                if row:
                    devices.append(
                        self._device(db, row)
                    )

            activity = [
                dict(row)
                for row in db.execute("""
                    SELECT *
                    FROM network_activity
                    ORDER BY id DESC
                    LIMIT 50
                """)
            ]

            history = []

            for row in db.execute("""
                SELECT
                    id,
                    scanned_at,
                    subnet,
                    snapshot
                FROM network_scans
                ORDER BY id DESC
                LIMIT 30
            """):

                history.append({
                    "id": row["id"],
                    "scanned_at": row["scanned_at"],
                    "subnet": row["subnet"],
                    "device_count": len(
                        json.loads(
                            row["snapshot"]
                        )["device_ids"]
                    ),
                })

            tests = []

            for row in db.execute("""
                SELECT
                    p.*,
                    d.label,
                    d.hostname,
                    d.ip_address,
                    d.mac_address,
                    d.vendor,
                    d.is_local_device,
                    d.is_gateway
                FROM device_ping_tests p
                JOIN discovered_devices d
                    ON p.device_id=d.id
                LEFT JOIN device_security s
                    ON s.device_id=d.id
                WHERE s.forgotten_at IS NULL
                AND julianday(p.tested_at)
                    >=julianday(d.first_seen)
                ORDER BY p.id DESC
                LIMIT 30
            """):

                tests.append({
                    "id": row["id"],
                    "device_id": row["device_id"],
                    "name": self._device_name(dict(row)),
                    "ip_address": row["ip_address"],
                    **json.loads(row["result"]),
                })

        replies = [
            reply
            for device in devices
            if device["ping"]
            for reply in device["ping"]["replies"]
        ]

        responded = [
            reply["latency_ms"]
            for reply in replies
            if reply["latency_ms"] is not None
        ]

        return {
            "network": saved["network"],
            "scanned_at": saved["scanned_at"],
            "devices": devices,
            "topology": {
                "type": "subnet_membership",
                "physical_links_known": False,
            },
            "metrics": {
                "average_latency_ms": (
                    sum(responded) / len(responded)
                    if responded
                    else None
                ),
                "packet_loss_percent": (
                    (
                        len(replies) - len(responded)
                    ) / len(replies) * 100
                    if replies
                    else None
                ),
                "tested_devices": sum(
                    device["ping"] is not None
                    for device in devices
                ),
            },
            "activities": activity,
            "scan_history": history,
            "test_history": tests,
        }

    # ==================================================
    # GET DEVICE
    # ==================================================

    def get_device(self, identifier):

        with self.auth.connect() as db:

            row = db.execute(
                """
                SELECT *
                FROM discovered_devices
                WHERE id=?
                """,
                (identifier,),
            ).fetchone()

            if not row:
                raise AuthError(
                    "Device not found. "
                    "Run a discovery scan first.",
                    404,
                )

            return self._device(db, row)

    # ==================================================
    # DEVICE DETAILS AND HISTORY
    # ==================================================

    def device_detail(self, identifier):
        """Recent history for one device,
        independent of global feed limits.
        """

        with self.auth.connect() as db:

            row = db.execute(
                """
                SELECT *
                FROM discovered_devices
                WHERE id=?
                """,
                (identifier,),
            ).fetchone()

            if not row:
                raise AuthError(
                    "Device not found.",
                    404,
                )

            device = self._device(db, row)

            device["activities"] = [
                dict(item)
                for item in db.execute(
                    """
                    SELECT *
                    FROM network_activity
                    WHERE device_id=?
                    ORDER BY id DESC
                    LIMIT 20
                    """,
                    (identifier,),
                )
            ]

            device["ping_history"] = [
                {
                    "id": item["id"],
                    **json.loads(item["result"]),
                }
                for item in db.execute(
                    """
                    SELECT id, result
                    FROM device_ping_tests
                    WHERE device_id=?
                    AND julianday(tested_at)
                        >=julianday(?)
                    ORDER BY id DESC
                    LIMIT 3
                    """,
                    (
                        identifier,
                        row["first_seen"],
                    ),
                )
            ]

        return device

    # ==================================================
    # SCAN REPORT
    # ==================================================

    def scan_report(self, identifier):
        """Devices in a saved scan and tests completed
        before the following scan.

        Scan membership is historical.
        Device details use current saved values.
        """

        with self.auth.connect() as db:

            scan = db.execute(
                """
                SELECT id, scanned_at, snapshot
                FROM network_scans
                WHERE id=?
                """,
                (identifier,),
            ).fetchone()

            if not scan:
                raise AuthError(
                    "Scan not found. "
                    "Select another saved scan.",
                    404,
                )

            following = db.execute(
                """
                SELECT scanned_at
                FROM network_scans
                WHERE id>?
                ORDER BY id
                LIMIT 1
                """,
                (identifier,),
            ).fetchone()

            end = following[0] if following else None

            saved = json.loads(scan["snapshot"])

            devices = []

            for device_id in saved["device_ids"]:

                row = db.execute(
                    """
                    SELECT *
                    FROM discovered_devices
                    WHERE id=?
                    """,
                    (device_id,),
                ).fetchone()

                if row:

                    device = self._format_device_metadata(
                        dict(row)
                    )

                    device["name"] = self._device_name(
                        device
                    )

                    device["ping_history"] = []

                    devices.append(device)

            by_id = {
                device["id"]: device
                for device in devices
            }

            for row in db.execute(
                """
                SELECT id, device_id, result
                FROM device_ping_tests
                WHERE julianday(tested_at)>=julianday(?)
                AND (
                    ? IS NULL
                    OR julianday(tested_at)<julianday(?)
                )
                ORDER BY id DESC
                """,
                (
                    scan["scanned_at"],
                    end,
                    end,
                ),
            ):

                if row["device_id"] in by_id:

                    by_id[
                        row["device_id"]
                    ]["ping_history"].append({
                        "id": row["id"],
                        **json.loads(row["result"]),
                    })

        return {
            "id": scan["id"],
            "scanned_at": scan["scanned_at"],
            "ended_at": end,
            "network": saved["network"],
            "devices": devices,
        }

    # ==================================================
    # ADMINISTRATOR DEVICE RECOGNITION
    # ==================================================

    def update_device(
        self,
        identifier,
        changes,
        actor,
    ):

        if not changes or set(changes) - {
            "label",
            "trust",
        }:
            raise AuthError(
                "Choose a device label or trust status."
            )

        if "label" in changes:

            if (
                not isinstance(changes["label"], str)
                or len(changes["label"].strip()) > 64
                or any(
                    ord(char) < 32
                    for char in changes["label"]
                )
            ):
                raise AuthError(
                    "Device labels must be at most "
                    "64 characters without control characters."
                )

        if (
            "trust" in changes
            and changes["trust"] not in (
                "trusted",
                "review",
                "flagged",
            )
        ):
            raise AuthError(
                "Trust must be trusted, review, or flagged."
            )

        with self.auth.connect() as db:

            db.execute("BEGIN IMMEDIATE")

            row = db.execute(
                """
                SELECT *
                FROM discovered_devices
                WHERE id=?
                """,
                (identifier,),
            ).fetchone()

            if not row:
                raise AuthError(
                    "Device not found.",
                    404,
                )

            state = db.execute(
                """
                SELECT forgotten_at
                FROM device_security
                WHERE device_id=?
                """,
                (identifier,),
            ).fetchone()

            if state and state[0]:
                raise AuthError(
                    "This device was forgotten. "
                    "Run a scan to rediscover it.",
                    409,
                )

            if "trust" in changes and row["mac_address"]:
                mac_address = row["mac_address"].upper()
                if changes["trust"] == "trusted":
                    db.execute(
                        """
                        INSERT INTO device_whitelist
                            (mac_address, added_at, added_by)
                        VALUES (?, ?, ?)
                        ON CONFLICT(mac_address)
                        DO UPDATE SET
                            added_at=excluded.added_at,
                            added_by=excluded.added_by
                        """,
                        (mac_address, timestamp(), actor),
                    )
                else:
                    db.execute(
                        "DELETE FROM device_whitelist WHERE mac_address=?",
                        (mac_address,),
                    )
                active_ids = [item[0] for item in db.execute("""
                    SELECT d.id
                    FROM discovered_devices d
                    LEFT JOIN device_security s ON s.device_id=d.id
                    WHERE UPPER(d.mac_address)=?
                    AND s.forgotten_at IS NULL
                """, (mac_address,))]
                db.execute("""
                    UPDATE discovered_devices SET trust=?
                    WHERE UPPER(mac_address)=?
                    AND id IN (
                        SELECT d.id FROM discovered_devices d
                        LEFT JOIN device_security s ON s.device_id=d.id
                        WHERE UPPER(d.mac_address)=?
                        AND s.forgotten_at IS NULL
                    )
                """, (changes["trust"], mac_address, mac_address))
                for device_id in active_ids:
                    db.execute("""
                        INSERT INTO device_security (device_id, flagged_at)
                        VALUES (?, ?)
                        ON CONFLICT(device_id)
                        DO UPDATE SET flagged_at=excluded.flagged_at
                    """, (
                        device_id,
                        timestamp() if changes["trust"] == "flagged" else None,
                    ))

            for field, value in changes.items():

                value = (
                    value.strip()
                    if field == "label"
                    else value
                )

                if value == row[field]:
                    continue

                db.execute(
                    f"""
                    UPDATE discovered_devices
                    SET {field}=?
                    WHERE id=?
                    """,
                    (value, identifier),
                )

                if field == "trust":

                    db.execute(
                        """
                        INSERT INTO device_security
                            (device_id, flagged_at)
                        VALUES (?, ?)
                        ON CONFLICT(device_id)
                        DO UPDATE SET
                            flagged_at=excluded.flagged_at
                        """,
                        (
                            identifier,
                            timestamp()
                            if value == "flagged"
                            else None,
                        ),
                    )

                name = self._device_name(dict(row))

                description = (
                    f"Device label updated: "
                    f"{value or row['ip_address']}"
                    if field == "label"
                    else f"{name} marked {value}"
                )

                self._activity(
                    db,
                    f"device_{field}",
                    description,
                    actor,
                    identifier,
                )

        return self.get_device(identifier)

    # ==================================================
    # SECURITY SNAPSHOT
    # ==================================================

    def security_snapshot(self):
        """Current blacklist, MAC whitelist, and forgotten-device records."""

        with self.auth.connect() as db:

            flagged = []

            for row in db.execute("""
                SELECT
                    d.*,
                    COALESCE(
                        s.flagged_at,
                        (
                            SELECT a.at
                            FROM network_activity a
                            WHERE a.device_id=d.id
                            AND a.kind='device_trust'
                            AND a.message LIKE '% marked flagged'
                            ORDER BY a.id DESC
                            LIMIT 1
                        )
                    ) AS flagged_at
                FROM discovered_devices d
                LEFT JOIN device_security s
                    ON s.device_id=d.id
                WHERE d.trust='flagged'
                AND s.forgotten_at IS NULL
                ORDER BY
                    julianday(flagged_at) DESC,
                    d.id DESC
            """):

                device = self._format_device_metadata(
                    dict(row)
                )

                device["name"] = self._device_name(
                    device
                )

                # Keep the actual available MAC address.
                # Do not overwrite it with None.

                flagged.append(device)

            forgotten = [
                {
                    **json.loads(row["snapshot"]),
                    "archive_id": row["id"],
                    "forgotten_at": row["forgotten_at"],
                }
                for row in db.execute("""
                    SELECT *
                    FROM forgotten_devices
                    ORDER BY id DESC
                """)
            ]

            whitelisted = []
            for row in db.execute("""
                SELECT
                    w.mac_address AS whitelist_mac,
                    w.added_at,
                    w.added_by,
                    d.*
                FROM device_whitelist w
                LEFT JOIN discovered_devices d
                    ON d.id=(
                        SELECT d2.id
                        FROM discovered_devices d2
                        LEFT JOIN device_security s2
                            ON s2.device_id=d2.id
                        WHERE UPPER(d2.mac_address)=w.mac_address
                        AND s2.forgotten_at IS NULL
                        ORDER BY julianday(d2.last_seen) DESC, d2.id DESC
                        LIMIT 1
                    )
                ORDER BY julianday(w.added_at) DESC, w.mac_address
            """):
                device = dict(row)
                device["mac_address"] = device["whitelist_mac"]
                device = self._format_device_metadata(device)
                device["name"] = self._device_name(device)
                whitelisted.append(device)

            available_devices = []
            seen_macs = set()
            for row in db.execute("""
                SELECT d.*
                FROM discovered_devices d
                LEFT JOIN device_security s ON s.device_id=d.id
                WHERE d.mac_address IS NOT NULL
                AND s.forgotten_at IS NULL
                ORDER BY julianday(d.last_seen) DESC, d.id DESC
            """):
                device = self._format_device_metadata(dict(row))
                mac_address = (device.get("mac_address") or "").upper()
                if not mac_address or mac_address in seen_macs:
                    continue
                seen_macs.add(mac_address)
                device["name"] = self._device_name(device)
                device["whitelisted"] = bool(db.execute(
                    "SELECT 1 FROM device_whitelist WHERE mac_address=?",
                    (mac_address,),
                ).fetchone())
                available_devices.append(device)

        return {
            "blacklisted_devices": flagged,
            "whitelisted_devices": whitelisted,
            "available_devices": available_devices,
            "forgotten_devices": forgotten,
        }

    def add_to_whitelist(self, mac_address, actor):
        """Whitelist a previously detected device by normalized MAC."""
        at = timestamp()
        with self.auth.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""
                SELECT d.id, d.hostname, d.ip_address, d.subnet, d.label,
                       d.vendor, d.mac_address
                FROM discovered_devices d
                LEFT JOIN device_security s ON s.device_id=d.id
                WHERE UPPER(d.mac_address)=?
                AND s.forgotten_at IS NULL
                ORDER BY julianday(d.last_seen) DESC, d.id DESC
                LIMIT 1
            """, (mac_address,)).fetchone()
            if not row:
                raise AuthError(
                    "This MAC address is not associated with a detected device.",
                    404,
                )
            db.execute("""
                INSERT INTO device_whitelist (mac_address, added_at, added_by)
                VALUES (?, ?, ?)
                ON CONFLICT(mac_address)
                DO UPDATE SET added_at=excluded.added_at,
                              added_by=excluded.added_by
            """, (mac_address, at, actor))
            identifiers = [item[0] for item in db.execute("""
                SELECT d.id
                FROM discovered_devices d
                LEFT JOIN device_security s ON s.device_id=d.id
                WHERE UPPER(d.mac_address)=?
                AND s.forgotten_at IS NULL
            """, (mac_address,))]
            db.execute("""
                UPDATE discovered_devices SET trust='trusted'
                WHERE UPPER(mac_address)=?
                AND id IN (
                    SELECT d.id FROM discovered_devices d
                    LEFT JOIN device_security s ON s.device_id=d.id
                    WHERE UPPER(d.mac_address)=?
                    AND s.forgotten_at IS NULL
                )
            """, (mac_address, mac_address))
            for identifier in identifiers:
                db.execute("""
                    INSERT INTO device_security (device_id, flagged_at)
                    VALUES (?, NULL)
                    ON CONFLICT(device_id) DO UPDATE SET flagged_at=NULL
                """, (identifier,))
            saved = self._format_device_metadata(dict(row))
            saved["name"] = self._device_name(saved)
            self._activity(
                db,
                "device_whitelisted",
                f"Device added to whitelist: {saved['name']} ({mac_address})",
                actor,
                row["id"],
            )

    def remove_from_whitelist(self, mac_address, actor):
        """Remove MAC authorization and return active records to Review."""
        with self.auth.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT mac_address FROM device_whitelist WHERE mac_address=?",
                (mac_address,),
            ).fetchone()
            if not row:
                raise AuthError("This MAC address is not whitelisted.", 404)
            db.execute(
                "DELETE FROM device_whitelist WHERE mac_address=?",
                (mac_address,),
            )
            active = list(db.execute("""
                SELECT d.id, d.hostname, d.ip_address, d.label
                FROM discovered_devices d
                LEFT JOIN device_security s ON s.device_id=d.id
                WHERE UPPER(d.mac_address)=?
                AND s.forgotten_at IS NULL
                AND d.trust='trusted'
            """, (mac_address,)))
            db.execute("""
                UPDATE discovered_devices SET trust='review'
                WHERE UPPER(mac_address)=? AND trust='trusted'
                AND id IN (
                    SELECT d.id FROM discovered_devices d
                    LEFT JOIN device_security s ON s.device_id=d.id
                    WHERE UPPER(d.mac_address)=?
                    AND s.forgotten_at IS NULL
                )
            """, (mac_address, mac_address))
            for device in active:
                self._activity(
                    db,
                    "device_whitelist_removed",
                    f"Device removed from whitelist: {self._device_name(dict(device))}",
                    actor,
                    device["id"],
                )

    # ==================================================
    # FORGET DEVICE
    # ==================================================

    def forget_device(self, identifier, actor):
        """Archive recognition without removing
        scan or measurement history.
        """

        at = timestamp()

        with self.auth.connect() as db:

            db.execute("BEGIN IMMEDIATE")

            row = db.execute(
                """
                SELECT *
                FROM discovered_devices
                WHERE id=?
                """,
                (identifier,),
            ).fetchone()

            if not row:
                raise AuthError(
                    "Device not found.",
                    404,
                )

            state = db.execute(
                """
                SELECT forgotten_at
                FROM device_security
                WHERE device_id=?
                """,
                (identifier,),
            ).fetchone()

            if state and state[0]:
                raise AuthError(
                    "This device is already forgotten.",
                    409,
                )

            if row["mac_address"]:
                db.execute(
                    "DELETE FROM device_whitelist WHERE mac_address=?",
                    (row["mac_address"].upper(),),
                )

            saved = self._format_device_metadata(
                dict(row)
            )

            saved["name"] = self._device_name(saved)

            # Preserve identification metadata
            # in the archived snapshot.

            db.execute(
                """
                INSERT INTO forgotten_devices (
                    device_id,
                    forgotten_at,
                    snapshot
                )
                VALUES (?, ?, ?)
                """,
                (
                    identifier,
                    at,
                    json.dumps(saved),
                ),
            )

            db.execute(
                """
                INSERT INTO device_security (
                    device_id,
                    forgotten_at
                )
                VALUES (?, ?)
                ON CONFLICT(device_id)
                DO UPDATE SET
                    forgotten_at=excluded.forgotten_at
                """,
                (identifier, at),
            )

            self._activity(
                db,
                "device_forgotten",
                f"Device forgotten: {saved['name']}",
                actor,
                identifier,
            )

    # ==================================================
    # SAVE PING TEST
    # ==================================================

    def save_ping(self, identifier, result, actor):

        value = {
            "tested_at": timestamp(result.tested_at),
            "status": result.status.value,
            "average_latency_ms":
                result.average_latency_ms,
            "maximum_latency_ms":
                result.maximum_latency_ms,
            "packet_loss_percent":
                result.packet_loss_percent,
            "replies": [
                {
                    "sequence": reply.sequence,
                    "latency_ms": reply.latency_ms,
                }
                for reply in result.replies
            ],
        }

        with self.auth.connect() as db:

            db.execute(
                """
                INSERT INTO device_ping_tests (
                    device_id,
                    tested_at,
                    result
                )
                VALUES (?, ?, ?)
                """,
                (
                    identifier,
                    value["tested_at"],
                    json.dumps(value),
                ),
            )

            self._activity(
                db,
                "ping_completed",
                (
                    f"Ping test completed · "
                    f"{result.ip_address} · "
                    f"{result.packet_loss_percent:g}% loss"
                ),
                actor,
                identifier,
            )

            db.execute("""
                DELETE FROM device_ping_tests
                WHERE id NOT IN (
                    SELECT id
                    FROM device_ping_tests
                    ORDER BY id DESC
                    LIMIT 1000
                )
            """)
