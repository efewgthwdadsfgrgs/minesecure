#!/usr/bin/env python3
import http.server
import ssl
import json
import threading
import time
from datetime import datetime
import os
import base64
import mysql.connector
from urllib.parse import urlparse, parse_qs
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = int(os.environ.get("PORT", "8081"))

TLS_CERT_FILE = "endpoint_tls_cert.pem"
TLS_KEY_FILE = "endpoint_tls_key.pem"
CLIENT_CA_FILE = "endpoint_ca.pem"
SIGNING_KEY_FILE = "endpoint_signing_private.pem"

MYSQL_CONFIG = {
    "host": os.environ.get("MYSQL_HOST", ""),
    "port": int(os.environ.get("MYSQL_PORT", "3306")),
    "user": os.environ.get("MYSQL_USER", ""),
    "password": os.environ.get("MYSQL_PASSWORD", ""),
    "database": os.environ.get("MYSQL_DATABASE", ""),
    "ssl_verify_cert": False,
    "ssl_verify_identity": False,
    "autocommit": True,
}

RATE_LIMIT_PER_MIN = 300
NONCE_TTL_SECONDS = 300
API_KEY = os.environ.get("API_KEY", "minesecure-api-key-change-me")

MIN_PLUGIN_VERSION = "2.2.0"
MAX_PLUGIN_VERSION = "2.2.0"
CURRENT_SERVER_VERSION = "2.2.0"

def parse_version(version_str):
    try:
        parts = version_str.strip().split(".")
        clean = []
        for p in parts:
            digits = "".join(ch for ch in p if ch.isdigit())
            clean.append(int(digits) if digits else 0)
        return tuple(clean)
    except (ValueError, AttributeError):
        return (0, 0, 0)

def version_ok(plugin_version):
    v = parse_version(plugin_version)
    return parse_version(MIN_PLUGIN_VERSION) <= v <= parse_version(MAX_PLUGIN_VERSION)

def parse_duration_to_datetime(duration_str):
    """Parse duration strings like '1m', '2h', '3d', '4mo', '5y' or combined '1m 2h'.
    Returns a datetime object or None if invalid/permanent."""
    import re
    from datetime import datetime, timedelta

    duration_str = duration_str.strip()
    if not duration_str:
        return None

    # Match patterns like: 1m, 2h, 3d, 4mo, 5y, or combined: 1m 2h 3d
    pattern = r'(\d+)\s*(mo|[mhdwy])'
    matches = re.findall(pattern, duration_str, re.IGNORECASE)
    if not matches:
        return None

    total_seconds = 0
    for value, unit in matches:
        value = int(value)
        unit = unit.lower()
        if unit == 'm':
            total_seconds += value * 60
        elif unit == 'h':
            total_seconds += value * 3600
        elif unit == 'd':
            total_seconds += value * 86400
        elif unit == 'mo':
            total_seconds += value * 2592000  # 30 days
        elif unit == 'y':
            total_seconds += value * 31536000  # 365 days
        elif unit == 'w':
            total_seconds += value * 604800

    return datetime.now() + timedelta(seconds=total_seconds)

PLUGIN_RELEASES_DIR = os.environ.get("PLUGIN_RELEASES_DIR", "releases")
PLUGIN_UPDATE_BRANCHES = ["stable", "dev"]
DEFAULT_UPDATE_BRANCH = "stable"
PLUGIN_MANIFEST_FILE = os.path.join(PLUGIN_RELEASES_DIR, "manifest.json")

def load_plugin_manifest():
    try:
        with open(PLUGIN_MANIFEST_FILE, "r") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {
            "stable": {
                "latest": "2.0.8",
                "releases": {
                    "2.0.7": {
                        "url": f"/v1/plugin/download?version=2.0.7&branch=stable",
                        "filename": "MineSecure-2.0.7-secure.jar",
                        "sha256": "43693910e97d7ed727b0d93af820c060140fc94122316eaabfcf1166679498f3",
                    }
                }
            },
            "dev": {
                "latest": "2.0.1",
                "releases": {}
            }
        }

def save_plugin_manifest(manifest):
    os.makedirs(PLUGIN_RELEASES_DIR, exist_ok=True)
    with open(PLUGIN_MANIFEST_FILE, "w") as f:
        json.dump(manifest, f, indent=2)

def is_plugin_outdated(plugin_version, branch):
    manifest = load_plugin_manifest()
    branch_data = manifest.get(branch, manifest.get(DEFAULT_UPDATE_BRANCH, {}))
    latest = branch_data.get("latest", CURRENT_SERVER_VERSION)
    return parse_version(plugin_version) < parse_version(latest)

def get_jar_hash_for_version(version, branch):
    manifest = load_plugin_manifest()
    branch_data = manifest.get(branch, manifest.get(DEFAULT_UPDATE_BRANCH, {}))
    releases = branch_data.get("releases", {})
    release_info = releases.get(version, {})
    return release_info.get("sha256")

def get_latest_for_branch(branch):
    manifest = load_plugin_manifest()
    branch_data = manifest.get(branch, manifest.get(DEFAULT_UPDATE_BRANCH, {}))
    latest_version = branch_data.get("latest", CURRENT_SERVER_VERSION)
    releases = branch_data.get("releases", {})
    release_info = releases.get(latest_version, {})
    return {
        "version": latest_version,
        "url": release_info.get("url", f"/v1/plugin/download?version={latest_version}&branch={branch}"),
        "filename": release_info.get("filename", f"MineSecure-{latest_version}-secure.jar"),
        "sha256": release_info.get("sha256", ""),
    }

def get_db_connection():
    return mysql.connector.connect(
        host=MYSQL_CONFIG["host"],
        port=MYSQL_CONFIG["port"],
        user=MYSQL_CONFIG["user"],
        password=MYSQL_CONFIG["password"],
        database=MYSQL_CONFIG["database"],
        ssl_verify_cert=MYSQL_CONFIG["ssl_verify_cert"],
        ssl_verify_identity=MYSQL_CONFIG["ssl_verify_identity"],
        autocommit=True,
    )

def init_db():
    while True:
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            try:
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS nonces (
                        nonce VARCHAR(64) PRIMARY KEY,
                        server_id VARCHAR(128) NOT NULL,
                        ts BIGINT NOT NULL,
                        used TINYINT(1) NOT NULL DEFAULT 0
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS rate_limits (
                        server_id VARCHAR(128) NOT NULL,
                        endpoint VARCHAR(32) NOT NULL,
                        count INT NOT NULL DEFAULT 0,
                        start_ts BIGINT NOT NULL,
                        PRIMARY KEY (server_id, endpoint)
                    )
                """)
                # Add endpoint column if table already exists without it
                try:
                    cursor.execute("ALTER TABLE rate_limits ADD COLUMN endpoint VARCHAR(32) NOT NULL DEFAULT 'attest'")
                    cursor.execute("ALTER TABLE rate_limits DROP PRIMARY KEY, ADD PRIMARY KEY (server_id, endpoint)")
                except Exception:
                    pass  # Column already exists or primary key already composite
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS audit_log (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        timestamp BIGINT NOT NULL,
                        action VARCHAR(64) NOT NULL,
                        server_id VARCHAR(128) NOT NULL,
                        details JSON,
                        INDEX idx_timestamp (timestamp),
                        INDEX idx_server (server_id),
                        INDEX idx_action (action)
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS bans (
                        ban_id VARCHAR(64) PRIMARY KEY,
                        server_id VARCHAR(128) NOT NULL,
                        target VARCHAR(64) NOT NULL,
                        reason TEXT,
                        banner VARCHAR(64),
                        expires_at BIGINT NOT NULL,
                        created_at BIGINT NOT NULL,
                        INDEX idx_target (target),
                        INDEX idx_server (server_id)
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS plugin_releases (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        version VARCHAR(32) NOT NULL,
                        branch VARCHAR(32) NOT NULL,
                        filename VARCHAR(255) NOT NULL,
                        file_path VARCHAR(512) NOT NULL,
                        upload_ts BIGINT NOT NULL,
                        is_latest TINYINT(1) NOT NULL DEFAULT 0,
                        UNIQUE KEY uk_version_branch (version, branch),
                        INDEX idx_branch (branch),
                        INDEX idx_latest (is_latest)
                    )
                """)
                print("Database tables initialized.")
                return True
            finally:
                cursor.close()
                conn.close()
        except Exception as e:
            print(f"[DB] MySQL not available yet, retrying in 10s: {e}")
            time.sleep(10)

with open(SIGNING_KEY_FILE, "rb") as f:
    signing_key = serialization.load_pem_private_key(f.read(), password=None)

with open(CLIENT_CA_FILE, "rb") as f:
    client_ca_pem = f.read()

nonces = {}
rate_map = {}
audit_log = []
nonces_lock = threading.Lock()
rate_lock = threading.Lock()
audit_lock = threading.Lock()

def clean_nonces():
    now = time.time()
    with nonces_lock:
        expired = [n for n, v in nonces.items() if now - v["ts"] > NONCE_TTL_SECONDS]
        for n in expired:
            del nonces[n]
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM nonces WHERE ts < %s", (int((now - NONCE_TTL_SECONDS) * 1000),))
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"[DB] Nonce cleanup error: {e}")

def rate_limit_ok(server_id, endpoint):
    now = time.time()
    key = f"{server_id}:{endpoint}"
    with rate_lock:
        entry = rate_map.get(key, {"count": 0, "start": now})
        if now - entry["start"] > 60:
            entry = {"count": 0, "start": now}
        entry["count"] += 1
        rate_map[key] = entry
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO rate_limits (server_id, endpoint, count, start_ts) VALUES (%s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE count=%s, start_ts=%s",
                (server_id, endpoint, entry["count"], entry["start"], entry["count"], entry["start"])
            )
            cursor.close()
            conn.close()
        except Exception as e:
            print(f"[DB] Rate limit persist error: {e}")
        return entry["count"] <= RATE_LIMIT_PER_MIN

def log_audit(action, server_id, details):
    entry = {
        "timestamp": time.time(),
        "action": action,
        "server_id": server_id,
        "details": details,
    }
    with audit_lock:
        audit_log.append(entry)
        if len(audit_log) > 1000:
            audit_log.pop(0)
        print(f"[AUDIT] {action} server={server_id} {json.dumps(details)}")
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO audit_log (timestamp, action, server_id, details) VALUES (%s, %s, %s, %s)",
            (int(entry["timestamp"] * 1000), action, server_id, json.dumps(details))
        )
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"[DB] Audit persist error: {e}")

def sign_payload(payload_dict):
    payload_str = json.dumps(payload_dict, separators=(",", ":"))
    signature = signing_key.sign(payload_str.encode("utf-8"))
    return payload_str, base64.b64encode(signature).decode("ascii")

def verify_nonce(nonce, server_id):
    with nonces_lock:
        entry = nonces.get(nonce)
        if entry and entry["used"]:
            return False
        if entry and entry["server_id"] not in (None, server_id):
            return False
        if entry is None:
            nonces[nonce] = {"server_id": server_id, "ts": time.time(), "used": False}
            entry = nonces[nonce]
        if time.time() - entry["ts"] > NONCE_TTL_SECONDS:
            del nonces[nonce]
            return False
        entry["used"] = True
        return True

def store_nonce(nonce, server_id):
    with nonces_lock:
        nonces[nonce] = {"server_id": server_id, "ts": time.time(), "used": False}
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO nonces (nonce, server_id, ts, used) VALUES (%s, %s, %s, 0)",
            (nonce, server_id, int(time.time() * 1000))
        )
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"[DB] Nonce store error: {e}")

def store_ban(ban_id, server_id, target, reason, banner, expires_at, created_at):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO bans (ban_id, server_id, target, reason, banner, expires_at, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s) "
            "ON DUPLICATE KEY UPDATE reason=VALUES(reason), banner=VALUES(banner), expires_at=VALUES(expires_at)",
            (ban_id, server_id, target, reason, banner, expires_at, created_at)
        )
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"[DB] Ban store error: {e}")

class MineSecureHandler(http.server.BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        print(f"[HTTP] {format % args}")

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return None

    def _send_json(self, code, data):
        body = json.dumps(data).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # Client disconnected before response could be sent

    def _get_client_cert_info(self):
        try:
            cert = self.connection.getpeercert()
        except AttributeError:
            return None
        if not cert:
            return None
        subject = dict(x[0] for x in cert.get("subject", ()))
        return {"cn": subject.get("commonName", "")}

    def _check_auth(self):
        cert_info = self._get_client_cert_info()
        if cert_info:
            return cert_info["cn"]
        api_key = self.headers.get("X-API-Key", "")
        if api_key == API_KEY:
            return "plugin-via-funnel"
        return None

    def do_POST(self):
        path = self.path

        body = self._read_body()
        if body is None:
            self._send_json(400, {"error": "Invalid JSON"})
            return

        if path == "/attest/startup":
            server_id = None
        else:
            # No auth required - attestation already happened
            # Nonce is verified below for each endpoint
            server_id = "plugin-via-attest"

        if path == "/attest/startup":
            nonce = body.get("nonce")
            ts = body.get("ts")
            plugin_name = body.get("plugin", "MineSecure")
            version = body.get("version", "2.0.1")
            branch = body.get("branch", DEFAULT_UPDATE_BRANCH)

            if branch not in PLUGIN_UPDATE_BRANCHES:
                branch = DEFAULT_UPDATE_BRANCH

            if not nonce or not ts:
                self._send_json(400, {"error": "Missing nonce or timestamp"})
                return

            if abs(time.time() * 1000 - ts) > 60000:
                self._send_json(400, {"error": "Stale timestamp"})
                return

            # --- Version check (enforcer side) ---
            if not version_ok(version):
                latest_info = get_latest_for_branch(branch)
                self._send_json(426, {
                    "error": f"Plugin version {version} not compatible with enforcer. Required: {MIN_PLUGIN_VERSION}-{MAX_PLUGIN_VERSION}",
                    "min_version": MIN_PLUGIN_VERSION,
                    "max_version": MAX_PLUGIN_VERSION,
                    "server_version": CURRENT_SERVER_VERSION,
                    "update_required": True,
                    "latest_version": latest_info["version"] if latest_info else version,
                    "download_url": latest_info["url"] if latest_info else "",
                    "expected_sha256": latest_info["sha256"] if latest_info else "",
                })
                return

            # If plugin is outdated (not the latest on this branch), force auto-update before attestation.
            outdated = is_plugin_outdated(version, branch)
            if outdated:
                latest_info = get_latest_for_branch(branch)
                self._send_json(426, {
                    "error": f"Plugin version {version} is outdated. Latest: {latest_info['version'] if latest_info else 'unknown'}",
                    "min_version": MIN_PLUGIN_VERSION,
                    "max_version": MAX_PLUGIN_VERSION,
                    "server_version": CURRENT_SERVER_VERSION,
                    "update_required": True,
                    "latest_version": latest_info["version"] if latest_info else version,
                    "download_url": latest_info["url"] if latest_info else "",
                    "expected_sha256": latest_info["sha256"] if latest_info else "",
                })
                return

            # Version is current. Proceed with JAR hash verification.
            jar_hash = body.get("jar_hash")
            expected_hash = get_jar_hash_for_version(version, branch)
            if expected_hash:
                if not jar_hash:
                    self._send_json(426, {
                        "error": f"Plugin JAR hash required for version {version}. Please update the plugin JAR.",
                        "expected_hash": expected_hash,
                        "jar_hash_required": True,
                    })
                    return
                if jar_hash != expected_hash:
                    self._send_json(426, {
                        "error": f"Plugin JAR hash mismatch for version {version}. The JAR may be tampered or not the real update.",
                        "expected_hash": expected_hash,
                    })
                    return

            store_nonce(nonce, server_id)

            if not rate_limit_ok(server_id, "attest"):
                self._send_json(429, {"error": "Rate limit exceeded"})
                return

            log_audit("ATTEST_REQUEST", server_id, {"plugin": plugin_name, "version": version, "branch": branch, "outdated": False})

            payload_str, signature = sign_payload({
                "server_id": server_id,
                "authorized": True,
                "nonce": nonce,
                "ts": time.time(),
                "plugin": plugin_name,
                "version": version,
            })

            self._send_json(200, {
                "authorized": True,
                "approved": True,
                "compatible": True,
                "server_id": server_id,
                "server_version": CURRENT_SERVER_VERSION,
                "min_plugin_version": MIN_PLUGIN_VERSION,
                "max_plugin_version": MAX_PLUGIN_VERSION,
                "plugin": plugin_name,
                "version": version,
                "branch": branch,
                "update_required": False,
                "latest_version": version,
                "download_url": "",
                "jar_hash_required": bool(expected_hash),
                "expected_jar_hash": expected_hash or "",
                "nonce": nonce,
                "ts": str(int(time.time() * 1000)),
                "payload": payload_str,
                "signature": signature,
            })
            return

        elif path == "/v1/ban":
            target = body.get("target")
            reason = body.get("reason", "No reason given")
            banner = body.get("banner", "CONSOLE")
            duration = body.get("duration", "")  # e.g. "7d", "24h", "30m", or empty for permanent
            nonce = body.get("nonce")
            ts = body.get("ts")

            if not target or not nonce or not ts:
                self._send_json(400, {"error": "Missing required fields"})
                return

            if not verify_nonce(nonce, server_id):
                self._send_json(400, {"error": "Invalid or used nonce"})
                return

            if abs(time.time() * 1000 - ts) > 60000:
                self._send_json(400, {"error": "Stale timestamp"})
                return

            if not rate_limit_ok(server_id, "ban"):
                self._send_json(429, {"error": "Rate limit exceeded"})
                return

            log_audit("BAN_REQUEST", server_id, {"target": target, "reason": reason, "banner": banner, "duration": duration})

            approved = True
            if not approved:
                self._send_json(200, {"approved": False, "reason": "Ban denied by policy"})
                return

            # Optional uuid/ip from client for minesecure_bans table
            ban_uuid = body.get("uuid", "")
            ban_ip = body.get("ip", "")

            # Format timestamps for MySQL timestamp/datetime columns
            banned_at_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())

            # Parse duration into banned_until datetime
            banned_until = None
            if duration and str(duration).strip():
                banned_until = parse_duration_to_datetime(str(duration).strip())
                if banned_until:
                    banned_until_str = banned_until.strftime("%Y-%m-%d %H:%M:%S")
                else:
                    banned_until_str = None
            else:
                banned_until_str = None  # Permanent ban

            payload_str, signature = sign_payload({
                "username": target,
                "uuid": ban_uuid,
                "ip": ban_ip,
                "reason": reason,
                "banned_by": banner,
                "banned_at": banned_at_str,
                "unbanned": 0,
                "banned_until": banned_until_str,
                "timestamp": time.time(),
            })

            try:
                conn = get_db_connection()
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO minesecure_bans (username, uuid, ip, reason, banned_by, banned_at, unbanned, banned_until) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                    "ON DUPLICATE KEY UPDATE reason=VALUES(reason), banned_by=VALUES(banned_by), unbanned=VALUES(unbanned), banned_until=VALUES(banned_until)",
                    (target, ban_uuid, ban_ip, reason, banner, banned_at_str, 0, banned_until_str)
                )
                cursor.close()
                conn.close()
            except Exception as e:
                print(f"[DB] Ban store error: {e}")
                self._send_json(500, {"error": f"Database error: {str(e)}"})
                return

            log_audit("BAN_APPROVED", server_id, {"target": target, "reason": reason, "duration": duration, "banned_until": banned_until_str})

            self._send_json(200, {
                "approved": True,
                "target": target,
                "reason": reason,
                "banner": banner,
                "banned_at": banned_at_str,
                "banned_until": banned_until_str,
                "duration": duration,
                "payload": payload_str,
                "signature": signature,
            })
            return

        elif path == "/v1/unban":
            target = body.get("target")
            nonce = body.get("nonce")
            ts = body.get("ts")

            if not target or not nonce or not ts:
                self._send_json(400, {"error": "Missing required fields"})
                return

            if not verify_nonce(nonce, server_id):
                self._send_json(400, {"error": "Invalid or used nonce"})
                return

            if abs(time.time() * 1000 - ts) > 60000:
                self._send_json(400, {"error": "Stale timestamp"})
                return

            if not rate_limit_ok(server_id, "unban"):
                self._send_json(429, {"error": "Rate limit exceeded"})
                return

            log_audit("UNBAN_REQUEST", server_id, {"target": target})

            try:
                conn = get_db_connection()
                cursor = conn.cursor()
                cursor.execute(
                    "UPDATE minesecure_bans SET unbanned = 1 WHERE username = %s AND unbanned = 0",
                    (target,)
                )
                cursor.close()
                conn.close()
            except Exception as e:
                print(f"[DB] Unban store error: {e}")
                return self._send_json(500, {"error": "Database error"})

            log_audit("UNBAN_APPROVED", server_id, {"target": target})
            self._send_json(200, {"approved": True})
            return

        elif path == "/v1/check":
            target = body.get("target")
            nonce = body.get("nonce")
            ts = body.get("ts")

            if not target or not nonce or not ts:
                self._send_json(400, {"error": "Missing required fields"})
                return

            if not verify_nonce(nonce, server_id):
                self._send_json(400, {"error": "Invalid or used nonce"})
                return

            if abs(time.time() * 1000 - ts) > 60000:
                self._send_json(400, {"error": "Stale timestamp"})
                return

            if not rate_limit_ok(server_id, "check"):
                self._send_json(429, {"error": "Rate limit exceeded"})
                return

            log_audit("CHECK_REQUEST", server_id, {"target": target})

            try:
                conn = get_db_connection()
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT reason, banned_by, banned_at, banned_until FROM minesecure_bans WHERE username = %s AND unbanned = 0 AND (banned_until IS NULL OR banned_until > %s) ORDER BY banned_at DESC LIMIT 1",
                    (target, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
                )
                row = cursor.fetchone()
                cursor.close()
                conn.close()
            except Exception as e:
                print(f"[DB] Check ban error: {e}")
                return self._send_json(500, {"error": f"Database error: {str(e)}"})

            if row is not None:
                reason, banned_by, banned_at, banned_until = row
                # Calculate remaining duration
                remaining = None
                if banned_until:
                    remaining_dt = banned_until - datetime.now()
                    if remaining_dt.total_seconds() > 0:
                        remaining = str(remaining_dt).split('.')[0]
                is_banned = True
                self._send_json(200, {
                    "banned": True,
                    "reason": reason or "No reason given",
                    "banned_by": banned_by or "Unknown",
                    "banned_at": str(banned_at) if banned_at else None,
                    "banned_until": str(banned_until) if banned_until else None,
                    "remaining": remaining,
                    "permanent": banned_until is None,
                })
            else:
                log_audit("CHECK_RESPONSE", server_id, {"target": target, "banned": False})
                self._send_json(200, {"banned": False})
            return

        elif path == "/v1/plugin/register":
            plugin_branch = body.get("branch", DEFAULT_UPDATE_BRANCH)
            if plugin_branch not in PLUGIN_UPDATE_BRANCHES:
                plugin_branch = DEFAULT_UPDATE_BRANCH
            outdated = is_plugin_outdated(version, plugin_branch)
            latest_info = get_latest_for_branch(plugin_branch) if outdated else None
            log_audit("PLUGIN_REGISTER", server_id, {"plugin": plugin_name, "version": version, "branch": plugin_branch, "outdated": outdated})
            self._send_json(200, {
                "branch": plugin_branch,
                "update_required": outdated,
                "latest_version": latest_info["version"] if latest_info else version,
                "download_url": latest_info["url"] if latest_info else "",
            })
            return

        else:
            self._send_json(404, {"error": "Not found"})

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "timestamp": time.time()})
        elif self.path == "/audit":
            self._send_json(200, {"status": "ok"})
        elif self.path == "/v1/plugin/latest":
            parsed = urlparse(self.path)
            params = parse_qs(parsed.query)
            branch = params.get("branch", [DEFAULT_UPDATE_BRANCH])[0]
            if branch not in PLUGIN_UPDATE_BRANCHES:
                branch = DEFAULT_UPDATE_BRANCH
            latest_info = get_latest_for_branch(branch)
            self._send_json(200, latest_info)
        elif self.path == "/v1/plugin/update-check":
            parsed = urlparse(self.path)
            params = parse_qs(parsed.query)
            version = params.get("version", ["0.0.0"])[0]
            branch = params.get("branch", [DEFAULT_UPDATE_BRANCH])[0]
            if branch not in PLUGIN_UPDATE_BRANCHES:
                branch = DEFAULT_UPDATE_BRANCH
            outdated = is_plugin_outdated(version, branch)
            latest_info = get_latest_for_branch(branch) if outdated else None
            self._send_json(200, {
                "version": version,
                "branch": branch,
                "outdated": outdated,
                "update_required": outdated,
                "latest_version": latest_info["version"] if latest_info else version,
                "download_url": latest_info["url"] if latest_info else "",
            })
        elif self.path.startswith("/v1/plugin/download"):
            parsed = urlparse(self.path)
            params = parse_qs(parsed.query)
            version = params.get("version", [None])[0]
            branch = params.get("branch", [DEFAULT_UPDATE_BRANCH])[0]
            if not version:
                self._send_json(400, {"error": "Missing version parameter"})
                return
            if branch not in PLUGIN_UPDATE_BRANCHES:
                branch = DEFAULT_UPDATE_BRANCH

            manifest = load_plugin_manifest()
            release_info = manifest.get(branch, {}).get("releases", {}).get(version)
            if not release_info:
                self._send_json(404, {"error": f"Release {version} not found on branch {branch}"})
                return

            filename = release_info.get("filename", f"MineSecure-{version}-secure.jar")
            file_path = os.path.join(PLUGIN_RELEASES_DIR, filename)

            if not os.path.exists(file_path):
                self._send_json(404, {"error": f"Plugin file not found: {filename}"})
                return

            try:
                with open(file_path, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/java-archive")
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except Exception as e:
                self._send_json(500, {"error": f"Failed to serve plugin: {str(e)}"})
        else:
            self._send_json(404, {"error": "Not found"})

if __name__ == "__main__":
    init_db()  # blocks until MySQL connects and tables are ready

    def cleanup_loop():
        while True:
            time.sleep(60)
            clean_nonces()

    threading.Thread(target=cleanup_loop, daemon=True).start()

    http_server = http.server.HTTPServer((LISTEN_HOST, LISTEN_PORT), MineSecureHandler)
    http_thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    http_thread.start()
    print(f"HTTP server listening on http://{LISTEN_HOST}:{LISTEN_PORT}")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(TLS_CERT_FILE, TLS_KEY_FILE)
    ctx.load_verify_locations(cadata=client_ca_pem.decode("utf-8"))
    ctx.verify_mode = ssl.CERT_REQUIRED

    https_server = http.server.HTTPServer((LISTEN_HOST, 8443), MineSecureHandler)
    https_server.socket = ctx.wrap_socket(https_server.socket, server_side=True)
    https_thread = threading.Thread(target=https_server.serve_forever, daemon=True)
    https_thread.start()
    print(f"HTTPS+mTLS server listening on https://{LISTEN_HOST}:8443")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down...")
        http_server.shutdown()
        https_server.shutdown()
