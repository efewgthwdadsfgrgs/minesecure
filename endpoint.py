#!/usr/bin/env python3
"""
MineSecure Ban Endpoint Server
Handles mTLS client connections (port 8443) and plain HTTP (port 8081 for Cloudflare Tunnel),
signs ban orders, and persists everything to MySQL.
"""

import http.server
import ssl
import json
import threading
import time
import os
import base64
import mysql.connector
from urllib.parse import urlparse, parse_qs
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption

# ==================== CONFIGURATION ====================

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 8081

# TLS certificate for HTTPS
TLS_CERT_FILE = "endpoint_tls_cert.pem"
TLS_KEY_FILE = "endpoint_tls_key.pem"

# CA for verifying client certificates (mTLS)
CLIENT_CA_FILE = "endpoint_ca.pem"

# Ed25519 signing key for ban orders
SIGNING_KEY_FILE = "endpoint_signing_private.pem"

# MySQL configuration (all from environment variables)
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

# Rate limiting: max requests per minute per server ID
RATE_LIMIT_PER_MIN = 10

# Nonce expiry in seconds
NONCE_TTL_SECONDS = 300

# API key for HTTP connections
API_KEY = os.environ.get("API_KEY", "minesecure-api-key-change-me")

# Plugin version compatibility
MIN_PLUGIN_VERSION = "2.0.0"
MAX_PLUGIN_VERSION = "2.0.1"
CURRENT_SERVER_VERSION = "2.0.1"


def parse_version(version_str):
    """Parse a version string like '2.0.1' or '2.0.1-secure' into a tuple of ints."""
    try:
        parts = version_str.strip().split(".")
        clean = []
        for p in parts:
            # Strip non-numeric suffixes (e.g. '1-secure' -> '1')
            digits = "".join(ch for ch in p if ch.isdigit())
            clean.append(int(digits) if digits else 0)
        return tuple(clean)
    except (ValueError, AttributeError):
        return (0, 0, 0)


def version_ok(plugin_version):
    """Check if the plugin version is within the accepted range."""
    v = parse_version(plugin_version)
    return parse_version(MIN_PLUGIN_VERSION) <= v <= parse_version(MAX_PLUGIN_VERSION)

# ==================== PLUGIN RELEASES / AUTO-UPDATE ====================

# Directory where plugin JAR releases are stored
PLUGIN_RELEASES_DIR = os.environ.get("PLUGIN_RELEASES_DIR", "releases")

# Update branches: stable = automatic normal updates, dev = opt-in only
PLUGIN_UPDATE_BRANCHES = ["stable", "dev"]

# Default branch if none specified
DEFAULT_UPDATE_BRANCH = "stable"

# Manifest file tracking releases per branch
PLUGIN_MANIFEST_FILE = os.path.join(PLUGIN_RELEASES_DIR, "manifest.json")


def load_plugin_manifest():
    """Load the releases manifest from disk."""
    try:
        with open(PLUGIN_MANIFEST_FILE, "r") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        # Default manifest with stable branch
        return {
            "stable": {
                "latest": "2.0.1",
                "releases": {
                    "2.0.1": {
                        "url": f"/v1/plugin/download?version=2.0.1&branch=stable",
                        "filename": "MineSecure-2.0.1-secure.jar",
                    }
                }
            },
            "dev": {
                "latest": "2.0.1",
                "releases": {}
            }
        }


def save_plugin_manifest(manifest):
    """Save the releases manifest to disk."""
    os.makedirs(PLUGIN_RELEASES_DIR, exist_ok=True)
    with open(PLUGIN_MANIFEST_FILE, "w") as f:
        json.dump(manifest, f, indent=2)


def is_plugin_outdated(plugin_version, branch):
    """Check if the plugin version is outdated for the given branch."""
    manifest = load_plugin_manifest()
    branch_data = manifest.get(branch, manifest.get(DEFAULT_UPDATE_BRANCH, {}))
    latest = branch_data.get("latest", CURRENT_SERVER_VERSION)
    return parse_version(plugin_version) < parse_version(latest)


def get_latest_for_branch(branch):
    """Get the latest version info for a branch."""
    manifest = load_plugin_manifest()
    branch_data = manifest.get(branch, manifest.get(DEFAULT_UPDATE_BRANCH, {}))
    latest_version = branch_data.get("latest", CURRENT_SERVER_VERSION)
    releases = branch_data.get("releases", {})
    release_info = releases.get(latest_version, {})
    return {
        "version": latest_version,
        "url": release_info.get("url", f"/v1/plugin/download?version={latest_version}&branch={branch}"),
        "filename": release_info.get("filename", f"MineSecure-{latest_version}-secure.jar"),
    }

# ==================== DATABASE ====================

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
                server_id VARCHAR(128) PRIMARY KEY,
                count INT NOT NULL DEFAULT 0,
                start_ts BIGINT NOT NULL
            )
        """)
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
    finally:
        cursor.close()
        conn.close()

# ==================== LOAD KEYS ====================

# Ed25519 signing key for ban orders
with open(SIGNING_KEY_FILE, "rb") as f:
    signing_key = serialization.load_pem_private_key(f.read(), password=None)

# CA for verifying client certificates (mTLS)
with open(CLIENT_CA_FILE, "rb") as f:
    client_ca_pem = f.read()

# ==================== STATE ====================

nonces = {}
rate_map = {}
audit_log = []
nonces_lock = threading.Lock()
rate_lock = threading.Lock()
audit_lock = threading.Lock()

# ==================== HELPERS ====================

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

def rate_limit_ok(server_id):
    now = time.time()
    with rate_lock:
        entry = rate_map.get(server_id, {"count": 0, "start": now})
        if now - entry["start"] > 60:
            entry = {"count": 0, "start": now}
        entry["count"] += 1
        rate_map[server_id] = entry
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO rate_limits (server_id, count, start_ts) VALUES (%s, %s, %s) "
                "ON DUPLICATE KEY UPDATE count=%s, start_ts=%s",
                (server_id, entry["count"], entry["start"], entry["count"], entry["start"])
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
        if not entry or entry["used"]:
            return False
        if entry["server_id"] != server_id:
            return False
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

# ==================== HTTP HANDLER ====================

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
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _get_client_cert_info(self):
        cert = self.connection.getpeercert()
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

        server_id = self._check_auth()
        if not server_id:
            self._send_json(403, {"error": "Authentication required - provide X-API-Key header or mTLS client cert"})
            return

        body = self._read_body()
        if body is None:
            self._send_json(400, {"error": "Invalid JSON"})
            return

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

            # Version compatibility check (enforcer API compatibility)
            if not version_ok(version):
                log_audit("ATTEST_VERSION_REJECTED", server_id, {"plugin": plugin_name, "version": version, "min": MIN_PLUGIN_VERSION, "max": MAX_PLUGIN_VERSION})
                self._send_json(426, {
                    "error": f"Plugin version {version} not compatible with enforcer. Required: {MIN_PLUGIN_VERSION}-{MAX_PLUGIN_VERSION}",
                    "min_version": MIN_PLUGIN_VERSION,
                    "max_version": MAX_PLUGIN_VERSION,
                    "server_version": CURRENT_SERVER_VERSION,
                })
                return

            store_nonce(nonce, server_id)

            if not rate_limit_ok(server_id):
                log_audit("RATE_LIMITED", server_id, {"action": "attest"})
                self._send_json(429, {"error": "Rate limit exceeded"})
                return

            log_audit("ATTEST_REQUEST", server_id, {"plugin": plugin_name, "version": version})

            payload_str, signature = sign_payload({
                "server_id": server_id,
                "authorized": True,
                "nonce": nonce,
                "ts": time.time(),
                "plugin": plugin_name,
                "version": version,
            })

            # Auto-update check: is the plugin outdated for its branch?
            outdated = is_plugin_outdated(version, branch)
            latest_info = get_latest_for_branch(branch) if outdated else None

            log_audit("ATTEST_REQUEST", server_id, {"plugin": plugin_name, "version": version, "branch": branch, "outdated": outdated})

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
                "update_required": outdated,
                "latest_version": latest_info["version"] if latest_info else version,
                "download_url": latest_info["url"] if latest_info else "",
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

            if not rate_limit_ok(server_id):
                log_audit("RATE_LIMITED", server_id, {"action": "ban", "target": target})
                self._send_json(429, {"error": "Rate limit exceeded"})
                return

            log_audit("BAN_REQUEST", server_id, {"target": target, "reason": reason, "banner": banner})

            approved = True
            if not approved:
                log_audit("BAN_DENIED", server_id, {"target": target, "reason": reason})
                self._send_json(200, {"approved": False, "reason": "Ban denied by policy"})
                return

            ban_id = "ban-" + base64.b64encode(os.urandom(8)).decode("ascii")
            expires_at = 0
            created_at = int(time.time())

            payload_str, signature = sign_payload({
                "ban_id": ban_id,
                "server_id": server_id,
                "target": target,
                "reason": reason,
                "banner": banner,
                "expires_at": expires_at,
                "timestamp": time.time(),
            })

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
                self._send_json(500, {"error": "Database error"})
                return

            log_audit("BAN_APPROVED", server_id, {"ban_id": ban_id, "target": target, "reason": reason})

            self._send_json(200, {
                "approved": True,
                "ban_id": ban_id,
                "target": target,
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

            if not rate_limit_ok(server_id):
                self._send_json(429, {"error": "Rate limit exceeded"})
                return

            log_audit("UNBAN_REQUEST", server_id, {"target": target})

            approved = True
            if approved:
                log_audit("UNBAN_APPROVED", server_id, {"target": target})
                self._send_json(200, {"approved": True})
            else:
                log_audit("UNBAN_DENIED", server_id, {"target": target})
                self._send_json(200, {"approved": False, "reason": "Unban denied"})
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

            if not rate_limit_ok(server_id):
                self._send_json(429, {"error": "Rate limit exceeded"})
                return

            log_audit("CHECK_REQUEST", server_id, {"target": target})

            try:
                conn = get_db_connection()
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT expires_at FROM bans WHERE target = %s AND (expires_at = 0 OR expires_at > %s)",
                    (target, int(time.time()))
                )
                row = cursor.fetchone()
                cursor.close()
                conn.close()
                is_banned = row is not None
            except Exception as e:
                print(f"[DB] Check ban error: {e}")
                return self._send_json(500, {"error": "Database error"})

            log_audit("CHECK_RESPONSE", server_id, {"target": target, "banned": is_banned})
            self._send_json(200, {"banned": is_banned})
            return

        elif path == "/v1/plugin/register":
            # Plugin reports its current branch for update tracking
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
            with audit_lock:
                self._send_json(200, audit_log[-100:])
        elif self.path == "/v1/plugin/latest":
            # Return latest version info for a branch
            parsed = urlparse(self.path)
            params = parse_qs(parsed.query)
            branch = params.get("branch", [DEFAULT_UPDATE_BRANCH])[0]
            if branch not in PLUGIN_UPDATE_BRANCHES:
                branch = DEFAULT_UPDATE_BRANCH
            latest_info = get_latest_for_branch(branch)
            self._send_json(200, latest_info)
        elif self.path.startswith("/v1/plugin/download"):
            # Serve a plugin JAR file for download
            parsed = urlparse(self.path)
            params = parse_qs(parsed.query)
            version = params.get("version", [None])[0]
            branch = params.get("branch", [DEFAULT_UPDATE_BRANCH])[0]
            if not version:
                self._send_json(400, {"error": "Missing version parameter"})
                return
            if branch not in PLUGIN_UPDATE_BRANCHES:
                branch = DEFAULT_UPDATE_BRANCH

            # Look up the file from manifest
            manifest = load_plugin_manifest()
            release_info = manifest.get(branch, {}).get("releases", {}).get(version)
            if not release_info:
                self._send_json(404, {"error": f"Release {version} not found on branch {branch}"})
                return

            filename = release_info.get("filename", f"MineSecure-{version}-secure.jar")
            file_path = os.path.join(PLUGIN_RELEASES_DIR, filename)

            # Fallback: check if file exists directly
            if not os.path.exists(file_path):
                # Try direct filename match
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
                log_audit("PLUGIN_DOWNLOAD", server_id, {"version": version, "branch": branch, "filename": filename})
            except Exception as e:
                self._send_json(500, {"error": f"Failed to serve plugin: {str(e)}"})
        else:
            self._send_json(404, {"error": "Not found"})

# ==================== MAIN ====================

if __name__ == "__main__":
    print("Initializing database...")
    init_db()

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

    print(f"MineSecure Enforcer running.")
    print(f"  HTTP (no mTLS):  http://{LISTEN_HOST}:{LISTEN_PORT}")
    print(f"  HTTPS + mTLS:    https://{LISTEN_HOST}:8443")
    print(f"  API Key for HTTP: {API_KEY}")
    print("Press Ctrl+C to stop")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down...")
        http_server.shutdown()
        https_server.shutdown()