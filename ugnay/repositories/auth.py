"""Authentication Account and Management module for UGNAY."""

"""handles user registration, login authentication, guest access,
account management, and session security using an SQLite database.

It supports three account roles:
    - admin: Administrator with account management privileges.
    - user: Regular registered user whose account requires approval.
    - guest: Temporary visitor account with limited access. """

from contextlib import contextmanager
import hashlib
import hmac
from pathlib import Path
import re
import secrets
import sqlite3
import time

from ..config import (
    GUEST_SESSION_SECONDS,
    PASSWORD_PBKDF2_ITERATIONS,
    REMEMBERED_SESSION_SECONDS,
    SCHEMA_RESOURCE,
    STANDARD_SESSION_SECONDS,
)


class AuthError(ValueError):
    """
    Represents an authentication or account management error. Status attribute stores the corresponding HTTP status code
    so UGNAY can return an appropriate response.
    """
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def password_hash(password):
    """Hash a password using PBKDF2 with SHA-256 and a random salt."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PASSWORD_PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_PBKDF2_ITERATIONS}${salt}${digest.hex()}"


def password_matches(password, encoded):
    """Check if a password matches the stored hash."""
    try:
        algorithm, rounds, salt, expected = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), int(rounds))
        return hmac.compare_digest(digest.hex(), expected)
    except (ValueError, AttributeError):
        return False


def validate_password(password):
    """Validate the format and strength of a password."""
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        raise AuthError("Use a password between 12 and 128 characters.")


class AuthStore:
    """Manages user accounts and authentication using an SQLite database."""
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(
                SCHEMA_RESOURCE.read_text(encoding="utf-8")
            )

            db.execute("BEGIN IMMEDIATE")
            columns = {
                row["name"] for row in db.execute("PRAGMA table_info(users)")
            }
            if "approved" not in columns:
                db.execute(
                    "ALTER TABLE users ADD COLUMN approved INTEGER "
                    "NOT NULL DEFAULT 0 CHECK (approved IN (0, 1))"
                )
                db.execute("UPDATE users SET approved = 1")

            device_columns = {
                row["name"] for row in db.execute("PRAGMA table_info(discovered_devices)")
            }
            if "mac_address" not in device_columns:
                db.execute("ALTER TABLE discovered_devices ADD COLUMN mac_address TEXT")

        self.dummy_hash = password_hash(secrets.token_urlsafe(24))

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def public_user(row, db):
        if not row["active"]:
            status = "disabled"
        elif row["role"] == "guest":
            status = "guest"
        elif row["approved"]:
            status = "approved"
        else:
            status = "pending"

        permissions = []
        if status in ("approved", "guest"):
            permissions = [
                item["permission"]
                for item in db.execute(
                    "SELECT permission FROM role_permissions "
                    "WHERE role = ? ORDER BY permission",
                    (row["role"],),
                )
            ]

        return {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "role": row["role"],
            "active": row["active"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "status": status,
            "permissions": permissions,
        }
    
    def create_user(self, username, email, password, role="user"):
        if not isinstance(username, str) or not re.fullmatch(
            r"[A-Za-z0-9_.-]{3,32}", username.strip()
        ):
            raise AuthError("Use 3–32 letters, numbers, dots, underscores, or hyphens for your username.")

        if not isinstance(email, str) or len(email) > 254 or not re.fullmatch(
            r"[^\s@]+@[^\s@]+\.[^\s@]+", email.strip()
        ):
            raise AuthError("Enter a valid email address.")

        if role not in ("admin", "user"):
            raise AuthError("Invalid account role.")

        validate_password(password)
        approved = int(role == "admin")

        try:
            with self.connect() as db:
                cursor = db.execute(
                    "INSERT INTO users "
                    "(username, email, password_hash, role, created_at, approved) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        username.strip(),
                        email.strip().lower(),
                        password_hash(password),
                        role,
                        int(time.time()),
                        approved,
                    ),
                )
                row = db.execute(
                    "SELECT * FROM users WHERE id = ?",
                    (cursor.lastrowid,),
                ).fetchone()
                return self.public_user(row, db)
        except sqlite3.IntegrityError:
            raise AuthError("That username or email is already registered.", 409) from None

    def authenticate(self, identifier, password, guest_only=False):
        if not isinstance(identifier, str) or not isinstance(password, str) or len(identifier) > 254 or len(password) > 128:
            raise AuthError("Incorrect username/email or password.", 401)
        with self.connect() as db:
            row = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",
                             (identifier.strip(), identifier.strip())).fetchone()
            valid = password_matches(password, row["password_hash"] if row and row["password_hash"] else self.dummy_hash)
            if not valid or not row or not row["active"] or (row["expires_at"] and row["expires_at"] <= time.time()) or (guest_only and row["role"] != "guest"):
                raise AuthError("Incorrect username/email or password.", 401)
            return self.public_user(row, db)

    def create_guest(self, username):
        if not isinstance(username, str):
            raise AuthError("Enter a valid guest name.")
        name = username.strip() or "visitor"
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", name):
            raise AuthError("Use 3–24 letters, numbers, dots, underscores, or hyphens for your guest name.")
        now = int(time.time())
        with self.connect() as db:
            db.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
            db.execute("DELETE FROM users WHERE role='guest' AND expires_at<=?", (now,))
            cursor = db.execute("INSERT INTO users (username,role,created_at,expires_at) VALUES (?,'guest',?,?)",
                                (f"{name}-{secrets.token_hex(4)}", now, now + GUEST_SESSION_SECONDS))
            return self.public_user(db.execute("SELECT * FROM users WHERE id=?", (cursor.lastrowid,)).fetchone(), db)

    def new_session(self, user, remember=False):
        """Create a new session for a user and return the session token, CSRF token, and lifetime."""
        now = int(time.time())
        lifetime = (GUEST_SESSION_SECONDS if user["role"] == "guest" else
                    (REMEMBERED_SESSION_SECONDS if remember else STANDARD_SESSION_SECONDS))
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.connect() as db:
            db.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
            db.execute("INSERT INTO sessions VALUES (?,?,?,?,?)", (
                hashlib.sha256(token.encode()).hexdigest(), user["id"], csrf, now, now + lifetime))
        return token, csrf, lifetime

    def session(self, token):
        if not token or len(token) > 128:
            raise AuthError("Please log in to continue.", 401)
        now = int(time.time())
        with self.connect() as db:
            row = db.execute("""SELECT users.*, sessions.csrf_token, sessions.expires_at AS session_expiry
                FROM sessions JOIN users ON users.id=sessions.user_id
                WHERE token_hash=? AND sessions.expires_at>? AND active=1
                AND (users.expires_at IS NULL OR users.expires_at>?)""",
                (hashlib.sha256(token.encode()).hexdigest(), now, now)).fetchone()
            if row is None:
                raise AuthError("Your session has ended. Please log in again.", 401)
            return self.public_user(row, db), row["csrf_token"], row["session_expiry"]

    def logout(self, token):
        with self.connect() as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))

    def list_users(self):
        with self.connect() as db:
            return [self.public_user(row, db) for row in db.execute(
                "SELECT * FROM users WHERE expires_at IS NULL OR expires_at>? ORDER BY created_at DESC,id DESC", (int(time.time()),))]

    def update_user(self, actor_id, user_id, changes):
        allowed_fields = {"role", "active", "password", "approved"}
        if not isinstance(changes, dict) or not changes or set(changes) - allowed_fields:
            raise AuthError("Choose an approval, role, account status, or new password.")

        if "approved" in changes:
            if len(changes) != 1 or changes["approved"] is not True:
                raise AuthError("Submit approval by itself with approved set to true.")

        if "role" in changes and changes["role"] not in ("user", "admin", "guest"):
            raise AuthError("Invalid account role.")

        if "active" in changes and type(changes["active"]) is not bool:
            raise AuthError("Active must be true or false.")

        if "password" in changes:
            validate_password(changes["password"])

        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")

            actor = db.execute(
                "SELECT role, active, approved FROM users WHERE id = ?",
                (actor_id,),
            ).fetchone()
            if not actor or actor["role"] != "admin" or not actor["active"] or not actor["approved"]:
                raise AuthError("An approved, active administrator is required.", 403)

            row = db.execute(
                "SELECT * FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if not row:
                raise AuthError("Account not found.", 404)

            if "approved" in changes:
                if row["role"] != "user" or not row["active"] or row["approved"]:
                    raise AuthError("Only active, pending users can be approved.")

            if row["role"] == "guest":
                if "role" in changes and changes["role"] != "guest":
                    raise AuthError("Temporary guests must sign up for a permanent account.")
                if "password" in changes:
                    raise AuthError("Guests use temporary password-free sessions.")
            elif changes.get("role") == "guest":
                raise AuthError("Use Disable for a permanent account. Guest sessions are temporary.")

            if changes.get("role") == "admin" and not row["approved"]:
                raise AuthError("Approve this account before granting administrator access.")

            removes_admin_access = (
                changes.get("role", row["role"]) != "admin"
                or changes.get("active") is False
            )
            if user_id == actor_id and removes_admin_access:
                raise AuthError("You cannot remove your own administrator access.")

            if row["role"] == "admin" and row["active"] and removes_admin_access:
                admin_count = db.execute(
                    "SELECT COUNT(*) FROM users "
                    "WHERE role = 'admin' AND active = 1 AND approved = 1"
                ).fetchone()[0]
                if admin_count <= 1:
                    raise AuthError("At least one active administrator is required.")

            for field, value in changes.items():
                column = field
                if field == "password":
                    column = "password_hash"
                    value = password_hash(value)
                db.execute(
                    f"UPDATE users SET {column} = ? WHERE id = ?",
                    (value, user_id),
                )

            db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

            updated_user = db.execute(
                "SELECT * FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            return self.public_user(updated_user, db)

    def delete_user(self, actor_id, user_id):
        """Permanently remove an account and all of its sessions."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            actor = db.execute("SELECT role, active, approved FROM users WHERE id=?", (actor_id,)).fetchone()
            if not actor or actor["role"] != "admin" or not actor["active"] or not actor["approved"]:
                raise AuthError("An approved, active administrator is required.", 403)
            row = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            if not row:
                raise AuthError("Account not found.", 404)
            if user_id == actor_id:
                raise AuthError("You cannot delete your own administrator account.")
            if row["role"] == "admin" and row["active"] and row["approved"]:
                admin_count = db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND approved=1").fetchone()[0]
                if admin_count <= 1:
                    raise AuthError("At least one active administrator is required.")
            # Network observations are retained: their activity actor is text,
            # rather than a foreign key to this account.
            db.execute("DELETE FROM users WHERE id=?", (user_id,))

    def reset_password(self, identifier, password):
        validate_password(password)
        with self.connect() as db:
            row = db.execute("SELECT id FROM users WHERE (username=? COLLATE NOCASE OR email=? COLLATE NOCASE) AND role!='guest'", (identifier, identifier)).fetchone()
            if not row:
                raise AuthError("Account not found.", 404)
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash(password), row["id"]))
            db.execute("DELETE FROM sessions WHERE user_id=?", (row["id"],))
