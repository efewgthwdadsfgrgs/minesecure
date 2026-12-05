package com.minesecure.security;

import com.minesecure.MineSecure;
import org.bukkit.Bukkit;
import org.bukkit.plugin.java.JavaPlugin;

import javax.net.ssl.*;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import java.util.Base64;
import java.util.logging.Level;

public class SecureClient {

    private final JavaPlugin plugin;
    private final PublicKey verifyKey;
    private final SSLSocketFactory sslSocketFactory;
    private final String endpointUrl;
    private final String restartHookUrl;
    private final String serverId;
    private final boolean useMtls;
    private final String pluginBranch;
    private final boolean debug;

    private static final String PUBLIC_KEY_B64 = "MCowBQYDK2VwAyEAl8cVBHSTYbG2ZCZoXel9ZBmF2mzWX8jkuzTcgCSEa/Q=";
    private static final String CLIENT_P12_RESOURCE = "/client.p12";
    private static final String CLIENT_P12_PASS = "changeit";
    private static final String ENDPOINT_CER_RESOURCE = "/endpoint.cer";

    public SecureClient(JavaPlugin plugin, String endpointUrl, String pluginBranch, String restartHookUrl, boolean debug) throws Exception {
        this.plugin = plugin;
        this.verifyKey = loadPublicKey();
        this.endpointUrl = endpointUrl;
        this.restartHookUrl = restartHookUrl;
        this.pluginBranch = pluginBranch != null && !pluginBranch.isEmpty() ? pluginBranch : "stable";
        this.debug = debug;

        boolean isHttps = endpointUrl.toLowerCase().startsWith("https://");
        boolean privateNetwork = endpointUrl.contains("100.") || endpointUrl.contains("192.168.") || endpointUrl.contains("172.");
        this.useMtls = isHttps && privateNetwork;

        if (this.useMtls) {
            checkMtlsCompatibility();
            this.sslSocketFactory = buildSslContext();
        } else {
            this.sslSocketFactory = null;
            if (isHttps && !privateNetwork) {
                if (debug) {
                plugin.getLogger().info("[MineSecure DEBUG] HTTPS endpoint detected but not on private network; mTLS not required.");
                }
            }
        }

        this.serverId = Bukkit.getPort() + "-" + UUID.randomUUID();

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] ===== SecureClient INIT =====");
        }
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Endpoint URL: " + endpointUrl);
        }
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Use mTLS: " + useMtls);
        }
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Update branch: " + pluginBranch);
        }
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Restart hook URL: " + restartHookUrl);
        }
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Server ID: " + serverId);
        }
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] ===== SecureClient INIT DONE =====");
        }
    }

    private void checkMtlsCompatibility() throws Exception {
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] ===== mTLS COMPATIBILITY CHECK =====");
        }

        InputStream clientP12Stream = getClass().getResourceAsStream(CLIENT_P12_RESOURCE);
        if (clientP12Stream == null) {
            throw new IOException("mTLS is required but client certificate resource not found: " + CLIENT_P12_RESOURCE);
        }
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(clientP12Stream, CLIENT_P12_PASS.toCharArray());
            if (debug) {
            plugin.getLogger().info("[MineSecure DEBUG] Client mTLS certificate (PKCS12) loaded successfully");
            }
        } finally {
            clientP12Stream.close();
        }

        InputStream endpointCerStream = getClass().getResourceAsStream(ENDPOINT_CER_RESOURCE);
        if (endpointCerStream == null) {
            throw new IOException("mTLS is required but endpoint pinning certificate resource not found: " + ENDPOINT_CER_RESOURCE);
        }
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate pinned = (X509Certificate) cf.generateCertificate(endpointCerStream);
            byte[] fp = MessageDigest.getInstance("SHA-256").digest(pinned.getEncoded());
            if (debug) {
            plugin.getLogger().info("[MineSecure DEBUG] Endpoint pinning certificate loaded: fingerprint=" + bytesToHex(fp));
            }
        } finally {
            endpointCerStream.close();
        }

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] mTLS compatibility check PASSED");
        plugin.getLogger().info("[MineSecure DEBUG] ===== mTLS COMPATIBILITY CHECK DONE =====");
        }
    }

    public boolean attestAndAuthorize() throws Exception {
        String nonce = UUID.randomUUID().toString();
        long ts = System.currentTimeMillis();

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] ===== ATTEST START =====");
        plugin.getLogger().info("[MineSecure DEBUG] Nonce: " + nonce);
        plugin.getLogger().info("[MineSecure DEBUG] Timestamp: " + ts);
        plugin.getLogger().info("[MineSecure DEBUG] Endpoint: " + endpointUrl + "/attest/startup");
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("serverId", serverId);
        body.put("plugin", "MineSecure");
        body.put("version", plugin.getDescription().getVersion());
        body.put("branch", pluginBranch);
        body.put("nonce", nonce);
        body.put("ts", ts);

        String jarHash = computeJarHash();
        if (jarHash != null) {
            body.put("jar_hash", jarHash);
            if (debug) {
            plugin.getLogger().info("[MineSecure DEBUG] JAR hash: " + jarHash);
            }
        }

        Map<String, Object> challenge;
        String latestVersion = null;
        String downloadUrl = null;
        try {
            String resp = postJson(endpointUrl + "/attest/startup", toJson(body), nonce);
            challenge = parseJson(resp);
        } catch (Exception e) {
            String errorMsg = e.getMessage();
            if (errorMsg != null && errorMsg.startsWith("HTTP 426")) {
                try {
                    int jsonStart = errorMsg.indexOf("{");
                    if (jsonStart >= 0) {
                        String errorBody = errorMsg.substring(jsonStart);
                        Map<String, Object> errorBodyMap = parseJson(errorBody);
                        Object updateRequiredObj = errorBodyMap.get("update_required");
                        boolean updateRequired = updateRequiredObj instanceof Boolean && ((Boolean) updateRequiredObj);
                        latestVersion = errorBodyMap.get("latest_version") != null ? errorBodyMap.get("latest_version").toString() : null;
                        downloadUrl = errorBodyMap.get("download_url") != null ? errorBodyMap.get("download_url").toString() : null;
                        String expectedSha256 = errorBodyMap.get("expected_sha256") != null ? errorBodyMap.get("expected_sha256").toString() : null;

                        if (updateRequired && latestVersion != null && downloadUrl != null) {
                            if (debug) {
                            plugin.getLogger().info("[MineSecure DEBUG] Plugin is outdated. Current: " + plugin.getDescription().getVersion() + ", Latest: " + latestVersion);
                            plugin.getLogger().info("[MineSecure DEBUG] Download URL: " + downloadUrl);
                            plugin.getLogger().info("[MineSecure DEBUG] Expected SHA256: " + expectedSha256);
                            }
                            try {
                                boolean updated = downloadAndReplacePlugin(downloadUrl, latestVersion, expectedSha256);
                                if (updated) {
                                    plugin.getLogger().severe("[MineSecure DEBUG] Plugin auto-update complete. Killing server process for restart...");
                                    try { Thread.sleep(1500); } catch (InterruptedException ignored) {}
                                    Runtime.getRuntime().halt(0);
                                } else {
                                    plugin.getLogger().severe("[MineSecure DEBUG] Plugin auto-update failed");
                                    return false;
                                }
                            } catch (Exception ex) {
                                plugin.getLogger().severe("[MineSecure DEBUG] Auto-update exception: " + ex.getMessage());
                                ex.printStackTrace();
                                return false;
                            }
                        }
                    }
                } catch (Exception ex) {
                    plugin.getLogger().severe("[MineSecure DEBUG] Failed to parse error response: " + ex.getMessage());
                    return false;
                }
            }
            return false;
        }

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Parsed response: " + challenge);
        }

        String payload = (String) challenge.get("payload");
        String signature = (String) challenge.get("signature");

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Payload present: " + (payload != null));
        plugin.getLogger().info("[MineSecure DEBUG] Signature present: " + (signature != null));
        if (signature != null) plugin.getLogger().info("[MineSecure DEBUG] Signature length: " + signature.length());
        }

        if (payload == null || signature == null) {
            plugin.getLogger().severe("[MineSecure DEBUG] Endpoint response missing payload/signature: " + challenge);
            return false;
        }

        if (!verifySignature(payload, signature)) {
            plugin.getLogger().severe("[MineSecure DEBUG] Signature verification FAILED!");
            return false;
        }
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Signature verified OK");
        }

        Object compatibleObj = challenge.get("compatible");
        if (compatibleObj instanceof Boolean && !((Boolean) compatibleObj)) {
            plugin.getLogger().severe("[MineSecure DEBUG] Enforcer reported plugin as INCOMPATIBLE");
            String minV = challenge.get("min_plugin_version") != null ? challenge.get("min_plugin_version").toString() : "unknown";
            String maxV = challenge.get("max_plugin_version") != null ? challenge.get("max_plugin_version").toString() : "unknown";
            String serverV = challenge.get("server_version") != null ? challenge.get("server_version").toString() : "unknown";
            plugin.getLogger().severe("[MineSecure DEBUG] Required plugin version: " + minV + "-" + maxV + ", enforcer version: " + serverV);
            return false;
        }

        String pluginVersion = plugin.getDescription().getVersion();
        String minV = challenge.get("min_plugin_version") != null ? challenge.get("min_plugin_version").toString() : null;
        String maxV = challenge.get("max_plugin_version") != null ? challenge.get("max_plugin_version").toString() : null;
        if (minV != null && maxV != null) {
            if (!versionInRange(pluginVersion, minV, maxV)) {
                plugin.getLogger().severe("[MineSecure DEBUG] Plugin version " + pluginVersion + " outside enforcer range " + minV + "-" + maxV);
                return false;
            }
            if (debug) {
            plugin.getLogger().info("[MineSecure DEBUG] Plugin version " + pluginVersion + " within enforcer range " + minV + "-" + maxV);
            }
        }

        Object updateRequiredObj = challenge.get("update_required");
        boolean updateRequired = updateRequiredObj instanceof Boolean && ((Boolean) updateRequiredObj);
        latestVersion = challenge.get("latest_version") != null ? challenge.get("latest_version").toString() : null;
        downloadUrl = challenge.get("download_url") != null ? challenge.get("download_url").toString() : null;
        String expectedSha256 = challenge.get("expected_sha256") != null ? challenge.get("expected_sha256").toString() : null;

        if (updateRequired && latestVersion != null && downloadUrl != null) {
            if (debug) {
            plugin.getLogger().info("[MineSecure DEBUG] Plugin is outdated. Current: " + pluginVersion + ", Latest: " + latestVersion);
            plugin.getLogger().info("[MineSecure DEBUG] Download URL: " + downloadUrl);
            plugin.getLogger().info("[MineSecure DEBUG] Expected SHA256: " + expectedSha256);
            }
            try {
                boolean updated = downloadAndReplacePlugin(downloadUrl, latestVersion, expectedSha256);
                if (updated) {
                    plugin.getLogger().severe("[MineSecure DEBUG] Plugin auto-update complete. Killing server process for restart...");
                    try { Thread.sleep(1500); } catch (InterruptedException ignored) {}
                    Runtime.getRuntime().halt(0);
                } else {
                    plugin.getLogger().severe("[MineSecure DEBUG] Plugin auto-update failed");
                    return false;
                }
            } catch (Exception ex) {
                plugin.getLogger().severe("[MineSecure DEBUG] Auto-update exception: " + ex.getMessage());
                ex.printStackTrace();
                return false;
            }
        }

        Boolean authorized = (Boolean) challenge.get("authorized");
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Authorized field: " + authorized);
        plugin.getLogger().info("[MineSecure DEBUG] ===== ATTEST COMPLETE =====");
        }
        return authorized != null && authorized;
    }

    private boolean downloadAndReplacePlugin(String downloadUrl, String latestVersion, String expectedSha256) throws Exception {
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] ===== PLUGIN AUTO-UPDATE =====");
        plugin.getLogger().info("[MineSecure DEBUG] Downloading from: " + downloadUrl);
        plugin.getLogger().info("[MineSecure DEBUG] Expected SHA256: " + expectedSha256);
        }

        String fullUrl = downloadUrl;
        if (downloadUrl.startsWith("/")) {
            fullUrl = endpointUrl + downloadUrl;
        }

        URL url = new URL(fullUrl);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        if (useMtls && conn instanceof HttpsURLConnection) {
            ((HttpsURLConnection) conn).setSSLSocketFactory(sslSocketFactory);
        }
        conn.setRequestMethod("GET");
        conn.setDoInput(true);

        int code = conn.getResponseCode();
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Download response code: " + code);
        }
        if (code != 200) {
            String body = readAll(code >= 400 ? conn.getErrorStream() : conn.getInputStream());
            conn.disconnect();
            throw new IOException("HTTP " + code + " downloading plugin: " + body);
        }

        File currentJar = new File(plugin.getClass().getProtectionDomain().getCodeSource().getLocation().toURI());
        File newJar = new File(currentJar.getParentFile(), "MineSecure-" + latestVersion + "-secure.jar");
        File tempJar = new File(currentJar.getParentFile(), "MineSecure-" + latestVersion + "-secure.jar.tmp." + System.currentTimeMillis());

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Current JAR: " + currentJar.getAbsolutePath());
        plugin.getLogger().info("[MineSecure DEBUG] Temp JAR: " + tempJar.getAbsolutePath());
        plugin.getLogger().info("[MineSecure DEBUG] New JAR: " + newJar.getAbsolutePath());
        }

        // Download to temp file while old JAR is still running in memory
        try (InputStream is = conn.getInputStream();
             FileOutputStream fos = new FileOutputStream(tempJar)) {
            byte[] buf = new byte[8192];
            int read;
            while ((read = is.read(buf)) != -1) {
                fos.write(buf, 0, read);
            }
        }
        conn.disconnect();

        // Verify SHA256 of downloaded file before replacing
        String actualSha256 = computeFileSha256(tempJar);
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Actual SHA256: " + actualSha256);
        }
        if (expectedSha256 != null && !expectedSha256.isEmpty()) {
            if (!expectedSha256.equalsIgnoreCase(actualSha256)) {
                plugin.getLogger().severe("[MineSecure DEBUG] SHA256 MISMATCH! Expected: " + expectedSha256 + ", Actual: " + actualSha256);
                tempJar.delete();
                return false;
            }
            plugin.getLogger().info("[MineSecure DEBUG] SHA256 verification PASSED");
        }

        // Shred the old JAR: overwrite before deletion
        if (currentJar.exists()) {
            shredFile(currentJar);
            if (!currentJar.delete()) {
                plugin.getLogger().severe("[MineSecure DEBUG] Failed to delete old JAR after shredding: " + currentJar.getAbsolutePath());
                currentJar.deleteOnExit();
            }
            plugin.getLogger().info("[MineSecure DEBUG] Shredded and deleted old JAR: " + currentJar.getName());
        }

        // Rename new JAR into place (atomic replace)
        if (!tempJar.renameTo(currentJar)) {
            plugin.getLogger().severe("[MineSecure DEBUG] Failed to rename new JAR into place");
            return false;
        }

        plugin.getLogger().info("[MineSecure DEBUG] Plugin auto-update complete. Old JAR shredded, new JAR renamed into place.");
        plugin.getLogger().info("[MineSecure DEBUG] ===== PLUGIN AUTO-UPDATE DONE =====");

        // Restart the server via the restart hook URL so Render redeploys with the new JAR
        plugin.getLogger().severe("[MineSecure DEBUG] Auto-update complete. Restarting server via webhook...");
        try { Thread.sleep(1500); } catch (InterruptedException ignored) {}
        if (restartHookUrl != null && !restartHookUrl.isEmpty()) {
            try {
                URL restartUrl = new URL(restartHookUrl);
                HttpURLConnection restartConn = (HttpURLConnection) restartUrl.openConnection();
                restartConn.setRequestMethod("POST");
                restartConn.setDoOutput(true);
                restartConn.setRequestProperty("Content-Type", "application/json");
                restartConn.setConnectTimeout(10000);
                restartConn.setReadTimeout(10000);
                int restartCode = restartConn.getResponseCode();
                plugin.getLogger().info("[MineSecure DEBUG] Restart webhook response code: " + restartCode);
                restartConn.disconnect();
            } catch (Exception e) {
                plugin.getLogger().severe("[MineSecure DEBUG] Restart webhook failed: " + e.getMessage());
                plugin.getLogger().severe("[MineSecure DEBUG] Falling back to halt(0)...");
                try { Thread.sleep(1500); } catch (InterruptedException ignored) {}
                Runtime.getRuntime().halt(0);
            }
        } else {
            plugin.getLogger().severe("[MineSecure DEBUG] No restart hook URL configured. Falling back to halt(0)...");
            try { Thread.sleep(1500); } catch (InterruptedException ignored) {}
            Runtime.getRuntime().halt(0);
        }
        return true;
    }

    private String computeFileSha256(File file) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = fis.read(buffer)) != -1) {
                md.update(buffer, 0, read);
            }
        }
        byte[] hashBytes = md.digest();
        StringBuilder sb = new StringBuilder();
        for (byte b : hashBytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private void shredFile(File file) throws Exception {
        if (!file.exists() || !file.canWrite()) {
            return;
        }
        long length = file.length();
        if (length == 0) {
            return;
        }
        java.util.Random random = new java.util.Random();
        byte[] buffer = new byte[8192];

        for (int pass = 0; pass < 3; pass++) {
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(file, "rw")) {
                long pos = 0;
                while (pos < length) {
                    int toWrite = (int) Math.min(buffer.length, length - pos);
                    random.nextBytes(buffer);
                    raf.seek(pos);
                    raf.write(buffer, 0, toWrite);
                    pos += toWrite;
                }
            }
        }

        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(file, "rw")) {
            raf.seek(0);
            raf.write(new byte[(int) length]);
        }
    }

    private static int[] parseVersionParts(String version) {
        String[] parts = version.split("\\.");
        int[] nums = new int[3];
        for (int i = 0; i < 3; i++) {
            String p = i < parts.length ? parts[i] : "0";
            String digits = p.replaceAll("[^0-9]", "");
            nums[i] = digits.isEmpty() ? 0 : Integer.parseInt(digits);
        }
        return nums;
    }

    private boolean versionInRange(String version, String min, String max) {
        try {
            int[] vp = parseVersionParts(version);
            int[] mp = parseVersionParts(min);
            int[] xp = parseVersionParts(max);
            return (vp[0] > mp[0] || (vp[0] == mp[0] && (vp[1] > mp[1] || (vp[1] == mp[1] && vp[2] >= mp[2]))))
                && (vp[0] < xp[0] || (vp[0] == xp[0] && (vp[1] < xp[1] || (vp[1] == xp[1] && vp[2] <= xp[2]))));
        } catch (Exception e) {
            plugin.getLogger().warning("[MineSecure DEBUG] Could not parse version range: " + e.getMessage());
            return true;
        }
    }

    private String computeJarHash() {
        try {
            File jarFile = new File(plugin.getClass().getProtectionDomain().getCodeSource().getLocation().toURI());
            if (!jarFile.exists()) {
                plugin.getLogger().warning("[MineSecure DEBUG] JAR file not found: " + jarFile.getAbsolutePath());
                return null;
            }
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (FileInputStream fis = new FileInputStream(jarFile)) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = fis.read(buffer)) != -1) {
                    md.update(buffer, 0, read);
                }
            }
            byte[] hashBytes = md.digest();
            StringBuilder sb = new StringBuilder();
            for (byte b : hashBytes) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            plugin.getLogger().warning("[MineSecure DEBUG] Could not compute JAR hash: " + e.getMessage());
            return null;
        }
    }

    public BanOrder requestBan(String target, String reason, String banner, String duration) throws Exception {
        String nonce = UUID.randomUUID().toString();
        long ts = System.currentTimeMillis();

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] ===== REQUEST BAN START =====");
        plugin.getLogger().info("[MineSecure DEBUG] Nonce: " + nonce);
        plugin.getLogger().info("[MineSecure DEBUG] Target: " + target);
        plugin.getLogger().info("[MineSecure DEBUG] Reason: " + reason);
        plugin.getLogger().info("[MineSecure DEBUG] Banner: " + banner);
        plugin.getLogger().info("[MineSecure DEBUG] Duration: " + duration);
        plugin.getLogger().info("[MineSecure DEBUG] Endpoint: " + endpointUrl + "/v1/ban");
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("action", "ban");
        body.put("serverId", serverId);
        body.put("target", target);
        body.put("reason", reason);
        body.put("banner", banner);
        body.put("duration", duration != null ? duration : "");
        body.put("nonce", nonce);
        body.put("ts", ts);

        String resp = postJson(endpointUrl + "/v1/ban", toJson(body), nonce);
        Map<String, Object> result = parseJson(resp);

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Parsed response: " + result);
        }

        boolean approved = (Boolean) result.getOrDefault("approved", false);
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Approved: " + approved);
        }

        if (!approved) {
            plugin.getLogger().info("[MineSecure DEBUG] Ban denied by endpoint");
            return null;
        }

        String signedPayload = (String) result.get("payload");
        String signature = (String) result.get("signature");

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Payload present: " + (signedPayload != null));
        plugin.getLogger().info("[MineSecure DEBUG] Signature present: " + (signature != null));
        }

        if (!verifySignature(signedPayload, signature)) {
            plugin.getLogger().severe("[MineSecure DEBUG] Ban order signature INVALID!");
            Bukkit.getPluginManager().disablePlugin(plugin);
            return null;
        }
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Ban signature verified OK");
        }

        Map<String, Object> order = parseJson(signedPayload);
        String banReason = (String) order.get("reason");
        String banBanner = (String) order.get("banner");
        String banDuration = (String) order.get("duration");
        String bannedAt = (String) order.get("banned_at");
        String bannedUntil = (String) order.get("banned_until");
        boolean permanent = (Boolean) order.getOrDefault("permanent", true);

        BanOrder bo = new BanOrder((String) order.get("target"), banReason != null ? banReason : "", banBanner != null ? banBanner : "", banDuration != null ? banDuration : "", bannedAt != null ? bannedAt : "", bannedUntil != null ? bannedUntil : "", permanent);
        plugin.getLogger().info("[MineSecure DEBUG] ===== REQUEST BAN COMPLETE =====");
        return bo;
    }

    public boolean requestUnban(String target) throws Exception {
        String nonce = UUID.randomUUID().toString();
        long ts = System.currentTimeMillis();

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] ===== REQUEST UNBAN START =====");
        plugin.getLogger().info("[MineSecure DEBUG] Nonce: " + nonce);
        plugin.getLogger().info("[MineSecure DEBUG] Target: " + target);
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("action", "unban");
        body.put("serverId", serverId);
        body.put("target", target);
        body.put("nonce", nonce);
        body.put("ts", ts);

        String resp = postJson(endpointUrl + "/v1/unban", toJson(body), nonce);
        Map<String, Object> result = parseJson(resp);

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Parsed response: " + result);
        }

        boolean ok = (Boolean) result.getOrDefault("approved", false);
        plugin.getLogger().info("[MineSecure DEBUG] Unban result: " + ok);
        plugin.getLogger().info("[MineSecure DEBUG] ===== REQUEST UNBAN COMPLETE =====");
        return ok;
    }

    public BanCheckResult checkBan(String target) throws Exception {
        String nonce = UUID.randomUUID().toString();
        long ts = System.currentTimeMillis();

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] ===== CHECK BAN START =====");
        plugin.getLogger().info("[MineSecure DEBUG] Nonce: " + nonce);
        plugin.getLogger().info("[MineSecure DEBUG] Target: " + target);
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("action", "check");
        body.put("serverId", serverId);
        body.put("target", target);
        body.put("nonce", nonce);
        body.put("ts", ts);

        String resp = postJson(endpointUrl + "/v1/check", toJson(body), nonce);
        Map<String, Object> result = parseJson(resp);

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Parsed response: " + result);
        }

        Boolean banned = (Boolean) result.getOrDefault("banned", false);
        String reason = (String) result.get("reason");
        String bannedBy = (String) result.get("banned_by");
        String bannedAt = (String) result.get("banned_at");
        String bannedUntil = (String) result.get("banned_until");
        String remaining = (String) result.get("remaining");
        Boolean permanentObj = (Boolean) result.get("permanent");
        boolean permanent = permanentObj != null && permanentObj;

        BanCheckResult bcr = new BanCheckResult(banned, reason, bannedBy, bannedAt, bannedUntil, remaining, permanent);
        plugin.getLogger().info("[MineSecure DEBUG] Ban check result: " + bcr);
        plugin.getLogger().info("[MineSecure DEBUG] ===== CHECK BAN COMPLETE =====");
        return bcr;
    }

    public void shutdown() {
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] SecureClient shutdown");
        }
    }

    private PublicKey loadPublicKey() throws Exception {
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Loading public key...");
        }
        byte[] keyBytes = Base64.getDecoder().decode(PUBLIC_KEY_B64);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
        PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(spec);
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Public key loaded: " + key.getAlgorithm());
        }
        return key;
    }

    private boolean verifySignature(String payload, String signatureB64) throws Exception {
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Verifying signature...");
        plugin.getLogger().info("[MineSecure DEBUG] Payload: " + payload);
        plugin.getLogger().info("[MineSecure DEBUG] Signature length: " + (signatureB64 != null ? signatureB64.length() : "null"));
        }
        Signature sig = Signature.getInstance("Ed25519");
        sig.initVerify(verifyKey);
        sig.update(payload.getBytes(StandardCharsets.UTF_8));
        boolean result = sig.verify(Base64.getDecoder().decode(signatureB64));
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Signature valid: " + result);
        }
        return result;
    }

    private SSLSocketFactory buildSslContext() throws Exception {
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Building SSL context...");
        }
        InputStream clientP12Stream = getClass().getResourceAsStream(CLIENT_P12_RESOURCE);
        if (clientP12Stream == null) {
            throw new IOException("Embedded resource not found: " + CLIENT_P12_RESOURCE);
        }
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(clientP12Stream, CLIENT_P12_PASS.toCharArray());
        clientP12Stream.close();
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] Client keystore loaded");
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, CLIENT_P12_PASS.toCharArray());

        InputStream endpointCerStream = getClass().getResourceAsStream(ENDPOINT_CER_RESOURCE);
        if (endpointCerStream == null) {
            throw new IOException("Embedded resource not found: " + ENDPOINT_CER_RESOURCE);
        }
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate pinned = (X509Certificate) cf.generateCertificate(endpointCerStream);
        endpointCerStream.close();

        X509TrustManager trustManager = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {}

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                if (chain == null || chain.length == 0) {
                    throw new CertificateException("No certificate chain presented");
                }
                byte[] serverCertDER = chain[0].getEncoded();
                try {
                    MessageDigest md = MessageDigest.getInstance("SHA-256");
                    byte[] serverFingerprint = md.digest(serverCertDER);
                    byte[] pinnedFingerprint = md.digest(pinned.getEncoded());
                    if (debug) {
                    plugin.getLogger().info("[MineSecure DEBUG] Pinned cert fingerprint: " + bytesToHex(pinnedFingerprint));
                    plugin.getLogger().info("[MineSecure DEBUG] Server cert fingerprint: " + bytesToHex(serverFingerprint));
                    }
                    if (!MessageDigest.isEqual(serverFingerprint, pinnedFingerprint)) {
                        plugin.getLogger().severe("[MineSecure DEBUG] Fingerprint MISMATCH!");
                        throw new CertificateException("Fingerprint mismatch");
                    }
                    if (debug) {
                    plugin.getLogger().info("[MineSecure DEBUG] Fingerprint MATCH");
                    }
                } catch (NoSuchAlgorithmException e) {
                    throw new CertificateException(e);
                }
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[]{pinned};
            }
        };

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), new TrustManager[]{trustManager}, null);
        HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] SSL context built successfully");
        }
        return ctx.getSocketFactory();
    }

    private X509Certificate loadPinnedCert() throws Exception {
        InputStream is = getClass().getResourceAsStream(ENDPOINT_CER_RESOURCE);
        if (is == null) throw new IOException("Embedded resource not found: " + ENDPOINT_CER_RESOURCE);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(is);
        is.close();
        return cert;
    }

    private String postJson(String urlStr, String jsonBody, String expectedNonce) throws Exception {
        if (urlStr == null || urlStr.isEmpty()) {
            throw new IOException("Endpoint URL is empty");
        }
        if (jsonBody == null) {
            throw new IOException("JSON body is null");
        }
        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] HTTP POST: " + urlStr);
        }
        URL url = new URL(urlStr);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();

        if (useMtls && conn instanceof HttpsURLConnection) {
            ((HttpsURLConnection) conn).setSSLSocketFactory(sslSocketFactory);
        }

        conn.setRequestMethod("POST");
        conn.setRequestProperty("Content-Type", "application/json");
        conn.setDoOutput(true);
        try (OutputStream os = conn.getOutputStream()) {
            os.write(jsonBody.getBytes(StandardCharsets.UTF_8));
        }

        int code = conn.getResponseCode();
        InputStream is = null;
        try {
            is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
        } catch (Exception e) {
            if (debug) {
            plugin.getLogger().info("[MineSecure DEBUG] Could not get response stream: " + e.getMessage());
            }
        }
        String body = readAll(is);
        conn.disconnect();

        if (debug) {
        plugin.getLogger().info("[MineSecure DEBUG] HTTP response code: " + code);
        }

        if (code != 200) {
            throw new IOException("HTTP " + code + ": " + body);
        }
        return body;
    }

    private String readAll(InputStream is) throws IOException {
        if (is == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        int b;
        while ((b = is.read()) != -1) sb.append((char) b);
        return sb.toString();
    }

    private String toJson(Map<String, Object> m) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> e : m.entrySet()) {
            if (!first) sb.append(",");
            sb.append("\"").append(escapeJson(String.valueOf(e.getKey()))).append("\":");
            Object v = e.getValue();
            if (v instanceof String) {
                sb.append("\"").append(escapeJson((String) v)).append("\"");
            } else if (v instanceof Boolean || v instanceof Number) {
                sb.append(v);
            } else {
                sb.append("\"").append(escapeJson(String.valueOf(v))).append("\"");
            }
            first = false;
        }
        sb.append("}");
        return sb.toString();
    }

    private String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> parseJson(String json) {
        Map<String, Object> map = new LinkedHashMap<>();
        json = json.trim();
        if (!json.startsWith("{") || !json.endsWith("}")) return map;
        json = json.substring(1, json.length() - 1);
        if (json.isEmpty()) return map;

        int i = 0;
        while (i < json.length()) {
            while (i < json.length() && (json.charAt(i) == ' ' || json.charAt(i) == '\t' || json.charAt(i) == '\n' || json.charAt(i) == '\r')) i++;
            if (i >= json.length()) break;
            if (json.charAt(i) != '"') { i++; continue; }
            i++;
            StringBuilder key = new StringBuilder();
            while (i < json.length() && json.charAt(i) != '"') {
                char c = json.charAt(i);
                if (c == '\\' && i + 1 < json.length()) {
                    i++;
                    char n = json.charAt(i);
                    switch (n) {
                        case '"' -> key.append('"');
                        case '\\' -> key.append('\\');
                        case 'n' -> key.append('\n');
                        case 'r' -> key.append('\r');
                        case 't' -> key.append('\t');
                        default -> key.append(n);
                    }
                } else key.append(c);
                i++;
            }
            i++;
            while (i < json.length() && (json.charAt(i) == ':' || json.charAt(i) == ' ' || json.charAt(i) == '\t')) i++;
            while (i < json.length() && (json.charAt(i) == ' ' || json.charAt(i) == '\t')) i++;
            if (i < json.length() && json.charAt(i) == '"') {
                i++;
                StringBuilder val = new StringBuilder();
                while (i < json.length() && json.charAt(i) != '"') {
                    char c = json.charAt(i);
                    if (c == '\\' && i + 1 < json.length()) {
                        i++;
                        char n = json.charAt(i);
                        switch (n) {
                            case '"' -> val.append('"');
                            case '\\' -> val.append('\\');
                            case 'n' -> val.append('\n');
                            case 'r' -> val.append('\r');
                            case 't' -> val.append('\t');
                            default -> val.append(n);
                        }
                    } else val.append(c);
                    i++;
                }
                i++;
                map.put(key.toString(), val.toString());
            } else {
                StringBuilder val = new StringBuilder();
                while (i < json.length() && json.charAt(i) != ',' && json.charAt(i) != '}') {
                    val.append(json.charAt(i));
                    i++;
                }
                String v = val.toString().trim();
                if (v.equalsIgnoreCase("true") || v.equalsIgnoreCase("false")) {
                    map.put(key.toString(), Boolean.parseBoolean(v));
                } else {
                    try { map.put(key.toString(), Long.parseLong(v)); }
                    catch (NumberFormatException e) { map.put(key.toString(), v); }
                }
            }
            while (i < json.length() && json.charAt(i) != ',') i++;
            if (i < json.length() && json.charAt(i) == ',') i++;
        }
        return map;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    public static class BanOrder {
        public final String target;
        public final String reason;
        public final String banner;
        public final String duration;
        public final String bannedAt;
        public final String bannedUntil;
        public final boolean permanent;

        public BanOrder(String target, String reason, String banner, String duration, String bannedAt, String bannedUntil, boolean permanent) {
            this.target = target;
            this.reason = reason;
            this.banner = banner;
            this.duration = duration;
            this.bannedAt = bannedAt;
            this.bannedUntil = bannedUntil;
            this.permanent = permanent;
        }
    }

    public static class BanCheckResult {
        public final boolean banned;
        public final String reason;
        public final String bannedBy;
        public final String bannedAt;
        public final String bannedUntil;
        public final String remaining;
        public final boolean permanent;

        public BanCheckResult(boolean banned, String reason, String bannedBy, String bannedAt, String bannedUntil, String remaining, boolean permanent) {
            this.banned = banned;
            this.reason = reason;
            this.bannedBy = bannedBy;
            this.bannedAt = bannedAt;
            this.bannedUntil = bannedUntil;
            this.remaining = remaining;
            this.permanent = permanent;
        }

        @Override
        public String toString() {
            return "BanCheckResult{banned=" + banned + ", reason='" + reason + "', bannedBy='" + bannedBy + "', bannedUntil='" + bannedUntil + "', remaining='" + remaining + "', permanent=" + permanent + "}";
        }
    }
}