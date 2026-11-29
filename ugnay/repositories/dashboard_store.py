"""UGNAY's dashboard and network-record management layer, using SQLite for persistence.
This module provides a simple interface for storing and retrieving network scans,
"""

from datetime import datetime, timezone
import json

from .auth import AuthError
from ..config import (
    ACTIVITY_FEED_LIMIT,
    DEVICE_ACTIVITY_LIMIT,
    DEVICE_PING_HISTORY_LIMIT,
    NETWORK_ACTIVITY_RETENTION,
    PING_TEST_RETENTION,
    SCAN_HISTORY_LIMIT,
    SCAN_RETENTION,
    TEST_HISTORY_LIMIT,
)


def timestamp(value=None):
    value = value or datetime.now(timezone.utc)
    return value.astimezone().isoformat()


class DashboardStore:
    """ Manage persistent network data used by the UGNAY dashboard.

    The authentication store provides the SQLite connection, while this
    class handles network scans, devices, activity logs, and ping records. """
    def __init__(self, auth):
        self.auth = auth

    @staticmethod
    def _activity(db, kind, message, actor=None, device_id=None):
        """ Record a network activity event in the database, keeping only the most recent 1,000 entries. """
        db.execute("INSERT INTO network_activity (at,kind,message,actor,device_id) VALUES (?,?,?,?,?)",
                   (timestamp(), kind, message, actor, device_id))
        db.execute(f"DELETE FROM network_activity WHERE id NOT IN (SELECT id FROM network_activity ORDER BY id DESC LIMIT {NETWORK_ACTIVITY_RETENTION})")

    def activity(self, kind, message, actor=None, device_id=None):
        with self.auth.connect() as db:
            self._activity(db, kind, message, actor, device_id)

    def save_scan(self, result, actor):
        at = timestamp(result.scanned_at)
        subnet = result.network.subnet
        with self.auth.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            previous = db.execute("SELECT snapshot FROM network_scans WHERE subnet=? ORDER BY id DESC LIMIT 1", (subnet,)).fetchone()
            previous_ids = set(json.loads(previous[0])["device_ids"]) if previous else set()
            device_ids = []
            for device in result.devices:
                existing = db.execute("""SELECT d.id,s.forgotten_at FROM discovered_devices d
                    LEFT JOIN device_security s ON s.device_id=d.id WHERE d.subnet=? AND d.ip_address=?""",
                    (subnet, device.ip_address)).fetchone()
                db.execute("""INSERT INTO discovered_devices (subnet,ip_address,hostname,first_seen,last_seen)
                    VALUES (?,?,?,?,?) ON CONFLICT(subnet,ip_address) DO UPDATE SET hostname=excluded.hostname,last_seen=excluded.last_seen""",
                    (subnet, device.ip_address, device.hostname, at, timestamp(device.last_seen) if device.last_seen else at))
                identifier = db.execute("SELECT id FROM discovered_devices WHERE subnet=? AND ip_address=?", (subnet, device.ip_address)).fetchone()[0]
                device_ids.append(identifier)
                if existing and existing["forgotten_at"]:
                    db.execute("UPDATE discovered_devices SET label='',trust='review',first_seen=? WHERE id=?", (at, identifier))
                    db.execute("UPDATE device_security SET flagged_at=NULL,forgotten_at=NULL WHERE device_id=?", (identifier,))
                    self._activity(db, "device_rediscovered", f"Forgotten device rediscovered: {device.hostname or device.ip_address}", actor, identifier)
                elif existing is None:
                    self._activity(db, "device_new", f"New device detected: {device.hostname or device.ip_address}", actor, identifier)
                elif identifier not in previous_ids:
                    self._activity(db, "device_returned", f"Device responded again: {device.hostname or device.ip_address}", actor, identifier)
            for identifier in previous_ids - set(device_ids):
                row = db.execute("""SELECT d.label,d.hostname,d.ip_address FROM discovered_devices d
                    LEFT JOIN device_security s ON s.device_id=d.id WHERE d.id=? AND s.forgotten_at IS NULL""", (identifier,)).fetchone()
                if not row:
                    continue
                self._activity(db, "device_absent", f"No longer responding in scan: {row['label'] or row['hostname'] or row['ip_address']}", actor, identifier)
            snapshot = {"network": {"local_ip": result.network.local_ip, "subnet": subnet}, "device_ids": device_ids, "scanned_at": at}
            db.execute("INSERT INTO network_scans (scanned_at,subnet,snapshot) VALUES (?,?,?)", (at, subnet, json.dumps(snapshot)))
            self._activity(db, "scan_completed", f"Scan completed · {len(device_ids)} responding devices", actor)
            db.execute(f"DELETE FROM network_scans WHERE id NOT IN (SELECT id FROM network_scans ORDER BY id DESC LIMIT {SCAN_RETENTION})")

    @staticmethod
    def _device(db, row):
        """ Return a dictionary representing a device, including its most recent ping result and status. """
        device = dict(row)
        latest = db.execute("""SELECT result FROM device_ping_tests WHERE device_id=?
            AND julianday(tested_at)>=julianday(?) ORDER BY id DESC LIMIT 1""", (device["id"], device["first_seen"])).fetchone()
        device["ping"] = json.loads(latest[0]) if latest else None
        device["name"] = device["label"] or device["hostname"] or "Unnamed device"
        device["status"] = device["ping"]["status"] if latest else "Not tested"
        device["parent_id"] = f"subnet:{device['subnet']}"
        return device

    def snapshot(self):
        """ Return the most recent network scan, including devices, activity, and metrics. """
        with self.auth.connect() as db:
            scan = db.execute("SELECT snapshot FROM network_scans ORDER BY id DESC LIMIT 1").fetchone()
            saved = json.loads(scan[0]) if scan else {"network": None, "device_ids": [], "scanned_at": None}
            devices = []
            for identifier in saved["device_ids"]:
                row = db.execute("""SELECT d.* FROM discovered_devices d LEFT JOIN device_security s ON s.device_id=d.id
                    WHERE d.id=? AND s.forgotten_at IS NULL""", (identifier,)).fetchone()
                if row:
                    devices.append(self._device(db, row))
            activity = [dict(row) for row in db.execute(f"SELECT * FROM network_activity ORDER BY id DESC LIMIT {ACTIVITY_FEED_LIMIT}")]
            history = []
            for row in db.execute(f"SELECT id,scanned_at,subnet,snapshot FROM network_scans ORDER BY id DESC LIMIT {SCAN_HISTORY_LIMIT}"):
                history.append({"id": row["id"], "scanned_at": row["scanned_at"], "subnet": row["subnet"],
                                "device_count": len(json.loads(row["snapshot"])["device_ids"])})
            tests = [{"id": row["id"], "device_id": row["device_id"], "name": row["label"] or row["hostname"] or row["ip_address"],
                      "ip_address": row["ip_address"], **json.loads(row["result"])} for row in db.execute(
                f"""SELECT p.*,d.label,d.hostname,d.ip_address FROM device_ping_tests p
                JOIN discovered_devices d ON p.device_id=d.id LEFT JOIN device_security s ON s.device_id=d.id
                WHERE s.forgotten_at IS NULL AND julianday(p.tested_at)>=julianday(d.first_seen)
                ORDER BY p.id DESC LIMIT {TEST_HISTORY_LIMIT}""")]
        replies = [reply for device in devices if device["ping"] for reply in device["ping"]["replies"]]
        responded = [reply["latency_ms"] for reply in replies if reply["latency_ms"] is not None]
        return {"network": saved["network"], "scanned_at": saved["scanned_at"], "devices": devices,
                "topology": {"type": "subnet_membership", "physical_links_known": False},
                "metrics": {"average_latency_ms": sum(responded) / len(responded) if responded else None,
                            "packet_loss_percent": (len(replies) - len(responded)) / len(replies) * 100 if replies else None,
                            "tested_devices": sum(device["ping"] is not None for device in devices)},
                "activities": activity, "scan_history": history, "test_history": tests}

    def get_device(self, identifier):
        """Return a device's current details, including its most recent ping result and status."""
        with self.auth.connect() as db:
            row = db.execute("SELECT * FROM discovered_devices WHERE id=?", (identifier,)).fetchone()
            if not row:
                raise AuthError("Device not found. Run a discovery scan first.", 404)
            return self._device(db, row)

    def device_detail(self, identifier):
        """Recent history for one device, independent of the global feed limits."""
        with self.auth.connect() as db:
            row = db.execute("SELECT * FROM discovered_devices WHERE id=?", (identifier,)).fetchone()
            if not row:
                raise AuthError("Device not found.", 404)
            device = self._device(db, row)
            device["activities"] = [dict(item) for item in db.execute(
                f"SELECT * FROM network_activity WHERE device_id=? ORDER BY id DESC LIMIT {DEVICE_ACTIVITY_LIMIT}", (identifier,))]
            device["ping_history"] = [{"id": item["id"], **json.loads(item["result"])} for item in db.execute(
                f"""SELECT id,result FROM device_ping_tests WHERE device_id=?
                    AND julianday(tested_at)>=julianday(?) ORDER BY id DESC LIMIT {DEVICE_PING_HISTORY_LIMIT}""", (identifier, row["first_seen"]))]
        return device

    def scan_report(self, identifier):
        """Devices in a saved scan and tests completed before the following scan.

        Scan membership is historical; device details use current saved values.
        Ping history is bounded by its existing 1,000-test retention limit.
        """
        with self.auth.connect() as db:
            scan = db.execute("SELECT id,scanned_at,snapshot FROM network_scans WHERE id=?", (identifier,)).fetchone()
            if not scan:
                raise AuthError("Scan not found. Select another saved scan.", 404)
            following = db.execute("SELECT scanned_at FROM network_scans WHERE id>? ORDER BY id LIMIT 1", (identifier,)).fetchone()
            end = following[0] if following else None
            saved = json.loads(scan["snapshot"])
            devices = []
            for device_id in saved["device_ids"]:
                row = db.execute("SELECT * FROM discovered_devices WHERE id=?", (device_id,)).fetchone()
                if row:
                    device = dict(row)
                    device["name"] = device["label"] or device["hostname"] or "Unnamed device"
                    device["ping_history"] = []
                    devices.append(device)
            by_id = {device["id"]: device for device in devices}
            for row in db.execute("""SELECT id,device_id,result FROM device_ping_tests
                    WHERE julianday(tested_at)>=julianday(?)
                    AND (? IS NULL OR julianday(tested_at)<julianday(?)) ORDER BY id DESC""",
                    (scan["scanned_at"], end, end)):
                if row["device_id"] in by_id:
                    by_id[row["device_id"]]["ping_history"].append({"id": row["id"], **json.loads(row["result"])})
        return {"id": scan["id"], "scanned_at": scan["scanned_at"], "ended_at": end,
                "network": saved["network"], "devices": devices}

    def update_device(self, identifier, changes, actor):
        if not changes or set(changes) - {"label", "trust"}:
            raise AuthError("Choose a device label or trust status.")
        if "label" in changes and (not isinstance(changes["label"], str) or len(changes["label"].strip()) > 64
                                   or any(ord(char) < 32 for char in changes["label"])):
            raise AuthError("Device labels must be at most 64 characters without control characters.")
        if "trust" in changes and changes["trust"] not in ("trusted", "review", "flagged"):
            raise AuthError("Trust must be trusted, review, or flagged.")
        with self.auth.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM discovered_devices WHERE id=?", (identifier,)).fetchone()
            if not row:
                raise AuthError("Device not found.", 404)
            state = db.execute("SELECT forgotten_at FROM device_security WHERE device_id=?", (identifier,)).fetchone()
            if state and state[0]:
                raise AuthError("This device was forgotten. Run a scan to rediscover it.", 409)
            for field, value in changes.items():
                value = value.strip() if field == "label" else value
                if value == row[field]:
                    continue
                db.execute(f"UPDATE discovered_devices SET {field}=? WHERE id=?", (value, identifier))
                if field == "trust":
                    db.execute("""INSERT INTO device_security (device_id,flagged_at) VALUES (?,?)
                        ON CONFLICT(device_id) DO UPDATE SET flagged_at=excluded.flagged_at""",
                        (identifier, timestamp() if value == "flagged" else None))
                name = row["label"] or row["hostname"] or row["ip_address"]
                description = f"Device label updated: {value or row['ip_address']}" if field == "label" else f"{name} marked {value}"
                self._activity(db, f"device_{field}", description, actor, identifier)
        return self.get_device(identifier)

    def security_snapshot(self):
        """All saved flags and immutable forget records, across scans/subnets."""
        with self.auth.connect() as db:
            flagged = []
            for row in db.execute("""SELECT d.*,COALESCE(s.flagged_at,
                    (SELECT a.at FROM network_activity a WHERE a.device_id=d.id AND a.kind='device_trust'
                     AND a.message LIKE '% marked flagged' ORDER BY a.id DESC LIMIT 1)) AS flagged_at
                    FROM discovered_devices d LEFT JOIN device_security s ON s.device_id=d.id
                    WHERE d.trust='flagged' AND s.forgotten_at IS NULL
                    ORDER BY julianday(flagged_at) DESC,d.id DESC"""):
                device = dict(row)
                device["name"] = device["label"] or device["hostname"] or "Unnamed device"
                device["mac_address"] = None
                flagged.append(device)
            forgotten = [{**json.loads(row["snapshot"]), "archive_id": row["id"],
                          "forgotten_at": row["forgotten_at"]} for row in db.execute(
                "SELECT * FROM forgotten_devices ORDER BY id DESC")]
        return {"blacklisted_devices": flagged, "forgotten_devices": forgotten}

    def forget_device(self, identifier, actor):
        """Archive recognition without removing scan or measurement history."""
        at = timestamp()
        with self.auth.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM discovered_devices WHERE id=?", (identifier,)).fetchone()
            if not row:
                raise AuthError("Device not found.", 404)
            state = db.execute("SELECT forgotten_at FROM device_security WHERE device_id=?", (identifier,)).fetchone()
            if state and state[0]:
                raise AuthError("This device is already forgotten.", 409)
            saved = dict(row)
            saved["name"] = saved["label"] or saved["hostname"] or "Unnamed device"
            saved["mac_address"] = None
            db.execute("INSERT INTO forgotten_devices (device_id,forgotten_at,snapshot) VALUES (?,?,?)",
                       (identifier, at, json.dumps(saved)))
            db.execute("""INSERT INTO device_security (device_id,forgotten_at) VALUES (?,?)
                ON CONFLICT(device_id) DO UPDATE SET forgotten_at=excluded.forgotten_at""", (identifier, at))
            self._activity(db, "device_forgotten", f"Device forgotten: {saved['name']}", actor, identifier)

    def save_ping(self, identifier, result, actor):
        value = {"tested_at": timestamp(result.tested_at), "status": result.status.value,
                 "average_latency_ms": result.average_latency_ms, "maximum_latency_ms": result.maximum_latency_ms,
                 "packet_loss_percent": result.packet_loss_percent,
                 "replies": [{"sequence": reply.sequence, "latency_ms": reply.latency_ms} for reply in result.replies]}
        with self.auth.connect() as db:
            db.execute("INSERT INTO device_ping_tests (device_id,tested_at,result) VALUES (?,?,?)", (identifier, value["tested_at"], json.dumps(value)))
            self._activity(db, "ping_completed", f"Ping test completed · {result.ip_address} · {result.packet_loss_percent:g}% loss", actor, identifier)
            db.execute(f"DELETE FROM device_ping_tests WHERE id NOT IN (SELECT id FROM device_ping_tests ORDER BY id DESC LIMIT {PING_TEST_RETENTION})")
