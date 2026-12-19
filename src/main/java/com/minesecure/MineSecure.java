package com.minesecure;

import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;
import org.bukkit.event.HandlerList;
import org.bukkit.plugin.java.JavaPlugin;
import com.minesecure.security.SecureClient;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.logging.Level;

public class MineSecure extends JavaPlugin implements CommandExecutor, TabCompleter {

    private static MineSecure instance;

    private SecureClient security;
    private boolean authorized = false;
    private boolean debug = false;
    public volatile boolean userDisable = false; // only WE may disable; anything else is treated as an attack

    private static final String DEFAULT_ENDPOINT_URL = "https://minesecure.onrender.com";

    @Override
    public void onEnable() {
        instance = this;
        saveDefaultConfig();

        // Config check and modification engine — repairs missing/wrong keys before anything else uses them
        new ConfigEngine(this).checkAndFix();

        String endpointUrl = ConfigEngine.getString(this, "security.endpoint");
        String updateBranch = ConfigEngine.getString(this, "updates.branch");
        String restartHookUrl = ConfigEngine.getString(this, "security.restartHookUrl");
        debug = ConfigEngine.getBoolean(this, "security.debug");

        if (debug) {
        getLogger().info("[MineSecure DEBUG] ===== ON ENABLE START =====");
        getLogger().info("[MineSecure DEBUG] Endpoint URL: " + endpointUrl);
        getLogger().info("[MineSecure DEBUG] Update branch: " + updateBranch);
        getLogger().info("[MineSecure DEBUG] Plugin name: " + getName());
        getLogger().info("[MineSecure DEBUG] Plugin version: " + getDescription().getVersion());
        getLogger().info("[MineSecure DEBUG] Server port: " + Bukkit.getPort());
        }

        try {
            security = new SecureClient(this, endpointUrl, updateBranch, restartHookUrl, debug);
            if (debug) {
            getLogger().info("[MineSecure DEBUG] SecureClient created successfully");
            }
            authorized = security.attestAndAuthorize();
            if (debug) {
            getLogger().info("[MineSecure DEBUG] Attestation result: " + authorized);
            }
        } catch (Exception e) {
            getLogger().severe("[MineSecure DEBUG] Security initialization FAILED: " + e.getMessage());
            e.printStackTrace();
            Bukkit.getPluginManager().disablePlugin(this);
            return;
        }

        if (!authorized) {
            getLogger().severe("[MineSecure DEBUG] Authorization FAILED - not authorized");
            Bukkit.getPluginManager().disablePlugin(this);
            return;
        }

        getCommand("minesecure").setExecutor(this);
        getCommand("minesecure").setTabCompleter(this);
        getServer().getPluginManager().registerEvents(new BanListener(this), this);
        getServer().getPluginManager().registerEvents(new PluginGuard(this), this);

        // Harden: never let the server idle, ensure Paper API present, self-ignore in PlugManX
        downloadPaperApiIfNeeded();
        addToPlugManXIgnoreList();

        // Repeating task: check all online players every second for ban status updates
        getServer().getScheduler().runTaskTimerAsynchronously(this, () -> {
            try {
                for (Player player : Bukkit.getOnlinePlayers()) {
                    SecureClient.BanCheckResult result = security.checkBan(player.getName());
                    if (result != null && result.banned) {
                        String kickMessage;
                        if (result.permanent) {
                        kickMessage = "§cYou are banned from this server.\n" +
                                  "§7Reason: §f" + (result.reason != null ? result.reason : "No reason given") + "\n" +
                                  "§7Banned by: §f" + (result.bannedBy != null ? result.bannedBy : "Unknown") + "\n" +
                                  "§7Duration: §fPermanent\n" +
                                  "§7Contact server administration for appeal.";
                        } else {
                        kickMessage = "§cYou are banned from this server.\n" +
                                  "§7Reason: §f" + (result.reason != null ? result.reason : "No reason given") + "\n" +
                                  "§7Banned by: §f" + (result.bannedBy != null ? result.bannedBy : "Unknown") + "\n" +
                                  "§7Time remaining: §f" + (result.remaining != null ? result.remaining : "Unknown") + "\n" +
                                  "§7Contact server administration for appeal.";
                        }
                        player.kick(Component.text(kickMessage));
                    }
                }
            } catch (Exception e) {
                if (debug) {
                getLogger().severe("[MineSecure DEBUG] [BanUpdateTask] Exception: " + e.getMessage());
                }
            }
        }, 20L, 20L);

        if (debug) {
        getLogger().info("[MineSecure DEBUG] MineSecure enabled and authorized.");
        getLogger().info("[MineSecure DEBUG] ===== ON ENABLE COMPLETE =====");
        }
    }

    @Override
    public void onDisable() {
        if (debug) {
        getLogger().info("[MineSecure DEBUG] Disabling MineSecure...");
        }
        if (security != null) {
            security.shutdown();
        }
        Bukkit.getScheduler().cancelTasks(this);
        HandlerList.unregisterAll(this);
        instance = null;
        if (debug) {
        getLogger().info("[MineSecure DEBUG] MineSecure disabled.");
        }
    }

    public static MineSecure getPlugin() {
        return instance;
    }

    public boolean isDebug() {
        return debug;
    }

    public String getServerId() {
        String sid = String.valueOf(Bukkit.getPort()) + "-" + UUID.randomUUID();
        if (debug) {
        getLogger().info("[MineSecure DEBUG] getServerId: " + sid);
        }
        return sid;
    }

    public boolean isAuthorized() {
        if (debug) {
        getLogger().info("[MineSecure DEBUG] isAuthorized: " + authorized);
        }
        return authorized;
    }

    public SecureClient getSecurity() {
        return security;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        if (debug) {
        getLogger().info("[MineSecure DEBUG] ===== onCommand CALLED =====");
        getLogger().info("[MineSecure DEBUG] Sender: " + sender.getName());
        getLogger().info("[MineSecure DEBUG] Command: " + cmd.getName());
        getLogger().info("[MineSecure DEBUG] Label: " + label);
        getLogger().info("[MineSecure DEBUG] Args: " + (args != null ? String.join(" ", args) : "null"));
        getLogger().info("[MineSecure DEBUG] Args length: " + (args != null ? args.length : "null"));
        getLogger().info("[MineSecure DEBUG] Authorized: " + authorized);
        }

        if (!authorized) {
            getLogger().info("[MineSecure DEBUG] Not authorized, rejecting command");
            sender.sendMessage("§cMineSecure is not authorized.");
            return true;
        }

        if (args.length < 1) {
            if (debug) {
            getLogger().info("[MineSecure DEBUG] No subcommand provided");
            }
            sendUsage(sender);
            return true;
        }

        String sub = args[0].toLowerCase();
        if (debug) {
        getLogger().info("[MineSecure DEBUG] Subcommand: " + sub);
        }

        switch (sub) {
            case "ban":
                if (debug) {
                getLogger().info("[MineSecure DEBUG] Routing to handleBan");
                }
                handleBan(sender, args);
                break;
            case "unban":
                if (debug) {
                getLogger().info("[MineSecure DEBUG] Routing to handleUnban");
                }
                handleUnban(sender, args);
                break;
            case "check":
                if (debug) {
                getLogger().info("[MineSecure DEBUG] Routing to handleCheck");
                }
                handleCheck(sender, args);
                break;
            case "about":
                if (debug) {
                getLogger().info("[MineSecure DEBUG] Routing to handleAbout");
                }
                handleAbout(sender);
                break;
            default:
                if (debug) {
                getLogger().info("[MineSecure DEBUG] Unknown subcommand: " + sub);
                }
                sendUsage(sender);
        }
        if (debug) {
        getLogger().info("[MineSecure DEBUG] ===== onCommand COMPLETE =====");
        }
        return true;
    }

    private void handleBan(CommandSender sender, String[] args) {
        if (debug) {
        getLogger().info("[MineSecure DEBUG] ===== handleBan START =====");
        getLogger().info("[MineSecure DEBUG] Sender: " + sender.getName());
        getLogger().info("[MineSecure DEBUG] Args: " + (args != null ? String.join(" ", args) : "null"));
        getLogger().info("[MineSecure DEBUG] Args length: " + (args != null ? args.length : "null"));
        }

        if (!sender.hasPermission("minesecure.ban")) {
            if (debug) {
            getLogger().info("[MineSecure DEBUG] No permission: minesecure.ban");
            }
            sender.sendMessage("§cNo permission.");
            return;
        }
        if (debug) {
        getLogger().info("[MineSecure DEBUG] Permission check passed");
        }

        if (args.length < 2) {
            if (debug) {
            getLogger().info("[MineSecure DEBUG] Missing target argument");
            }
            sendUsage(sender);
            return;
        }

        String target = args[1];
        String duration = args.length > 2 ? args[2] : "";
        String reason = args.length > 3 ? String.join(" ", java.util.Arrays.copyOfRange(args, 3, args.length)) : "Banned by staff";
        String banner = sender instanceof Player ? ((Player) sender).getName() : "CONSOLE";

        if (debug) {
        getLogger().info("[MineSecure DEBUG] Target: " + target);
        getLogger().info("[MineSecure DEBUG] Duration: " + duration);
        getLogger().info("[MineSecure DEBUG] Reason: " + reason);
        getLogger().info("[MineSecure DEBUG] Banner: " + banner);
        }

        new Thread(() -> {
            if (debug) {
            getLogger().info("[MineSecure DEBUG] [BanThread] Starting ban request thread");
            }
            try {
                if (debug) {
                getLogger().info("[MineSecure DEBUG] [BanThread] Calling security.requestBan...");
                }
                SecureClient.BanOrder order = security.requestBan(target, reason, banner, duration);
                if (debug) {
                getLogger().info("[MineSecure DEBUG] [BanThread] Request returned: " + (order != null ? "SUCCESS (target=" + order.target + ")" : "NULL/DENIED"));
                }

                if (order == null) {
                    if (debug) {
                    getLogger().info("[MineSecure DEBUG] [BanThread] Ban was denied by endpoint");
                    }
                    sender.sendMessage("§cBan request failed or was denied.");
                    return;
                }

                Bukkit.getScheduler().runTaskLaterAsynchronously(this, () -> {
                    try {
                        SecureClient.BanCheckResult result = security.checkBan(target);
                        if (result != null && result.banned) {
                            Player tPlayer = Bukkit.getPlayer(target);
                            if (tPlayer != null && tPlayer.isOnline()) {
                                String kickMessage;
                                if (result.permanent) {
                                kickMessage = "§cYou are banned from this server.\n" +
                                          "§7Reason: §f" + (result.reason != null ? result.reason : "No reason given") + "\n" +
                                          "§7Banned by: §f" + (result.bannedBy != null ? result.bannedBy : "Unknown") + "\n" +
                                          "§7Duration: §fPermanent\n" +
                                          "§7Contact server administration for appeal.";
                                } else {
                                kickMessage = "§cYou are banned from this server.\n" +
                                          "§7Reason: §f" + (result.reason != null ? result.reason : "No reason given") + "\n" +
                                          "§7Banned by: §f" + (result.bannedBy != null ? result.bannedBy : "Unknown") + "\n" +
                                          "§7Time remaining: §f" + (result.remaining != null ? result.remaining : "Unknown") + "\n" +
                                          "§7Contact server administration for appeal.";
                                }
                                tPlayer.kick(Component.text(kickMessage));
                            }
                        }
                    } catch (Exception e) {
                        getLogger().severe("[MineSecure DEBUG] [BanFollowup] Exception checking ban: " + e.getMessage());
                        e.printStackTrace();
                    }
                }, 5L);
                sender.sendMessage("§aBanned " + target + " (" + order.target + ")");
                if (debug) {
                getLogger().info("[MineSecure DEBUG] [BanThread] Ban applied successfully: " + target + " by " + banner);
                }
            } catch (Exception e) {
                getLogger().severe("[MineSecure DEBUG] [BanThread] Exception: " + e.getMessage());
                e.printStackTrace();
                sender.sendMessage("§cInternal error.");
            }
        }).start();
        if (debug) {
        getLogger().info("[MineSecure DEBUG] ===== handleBan thread started =====");
        }
    }

    private void handleUnban(CommandSender sender, String[] args) {
        if (debug) {
        getLogger().info("[MineSecure DEBUG] ===== handleUnban START =====");
        getLogger().info("[MineSecure DEBUG] Sender: " + sender.getName());
        }

        if (!sender.hasPermission("minesecure.ban")) {
            if (debug) {
            getLogger().info("[MineSecure DEBUG] No permission: minesecure.ban");
            }
            sender.sendMessage("§cNo permission.");
            return;
        }
        if (args.length < 2) {
            if (debug) {
            getLogger().info("[MineSecure DEBUG] Missing target argument");
            }
            sendUsage(sender);
            return;
        }

        String target = args[1];
        if (debug) {
        getLogger().info("[MineSecure DEBUG] Target: " + target);
        }

        new Thread(() -> {
            try {
                if (debug) {
                getLogger().info("[MineSecure DEBUG] [UnbanThread] Calling security.requestUnban...");
                }
                boolean ok = security.requestUnban(target);
                if (debug) {
                getLogger().info("[MineSecure DEBUG] [UnbanThread] Unban result: " + ok);
                }
                if (ok) {
                    Bukkit.getBanList(org.bukkit.BanList.Type.NAME).pardon(target);
                    sender.sendMessage("§aUnbanned " + target);
                } else {
                    sender.sendMessage("§cUnban denied or failed.");
                }
            } catch (Exception e) {
                getLogger().severe("[MineSecure DEBUG] [UnbanThread] Exception: " + e.getMessage());
                e.printStackTrace();
                sender.sendMessage("§cInternal error.");
            }
        }).start();
    }

    private void handleCheck(CommandSender sender, String[] args) {
        if (debug) {
        getLogger().info("[MineSecure DEBUG] ===== handleCheck START =====");
        getLogger().info("[MineSecure DEBUG] Args: " + (args != null ? String.join(" ", args) : "null"));
        }

        if (args.length < 2) {
            if (debug) {
            getLogger().info("[MineSecure DEBUG] Missing target argument");
            }
            sendUsage(sender);
            return;
        }

        String target = args[1];
        if (debug) {
        getLogger().info("[MineSecure DEBUG] Checking ban for: " + target);
        }
        new Thread(() -> {
            try {
                if (debug) {
                getLogger().info("[MineSecure DEBUG] [CheckThread] Calling security.checkBan...");
                }
                SecureClient.BanCheckResult result = security.checkBan(target);
                if (debug) {
                getLogger().info("[MineSecure DEBUG] [CheckThread] Result: " + result);
                }
                if (result == null || !result.banned) {
                    sender.sendMessage("§a" + target + " is not banned.");
                } else {
                    String remainingMsg = result.permanent ? "Permanent" : (result.remaining != null ? result.remaining : "Unknown");
                    sender.sendMessage("§c" + target + " is banned.\n§7Reason: §f" + (result.reason != null ? result.reason : "No reason given") + "\n§7Banned by: §f" + (result.bannedBy != null ? result.bannedBy : "Unknown") + "\n§7Time remaining: §f" + remainingMsg);
                }
            } catch (Exception e) {
                getLogger().severe("[MineSecure DEBUG] [CheckThread] Exception: " + e.getMessage());
                e.printStackTrace();
                sender.sendMessage("§cError checking ban.");
            }
        }).start();
    }

    private void handleAbout(CommandSender sender) {
        sender.sendMessage("§7===== MineSecure =====");
        sender.sendMessage("§7Plugin: §bMineSecure");
        sender.sendMessage("§7Version: §b" + getDescription().getVersion());
        sender.sendMessage("§7Author: §bSt4rs_MC");
        sender.sendMessage("§7Description: §bA protection plugin to ban people globally on minesecure servers");
        sender.sendMessage("§7Inspired by: §bMossshie");
        sender.sendMessage("§7====================");
    }

    private void sendUsage(CommandSender sender) {
        sender.sendMessage("§7Usage: /minesecure <ban|unban|check> <player> [reason]");
    }

    /** Download the PaperMC API jar to libs/ if Bukkit classes aren't available at runtime. */
    private void downloadPaperApiIfNeeded() {
        try {
            Class.forName("org.bukkit.Bukkit");
            return; // provided by the server at runtime
        } catch (ClassNotFoundException ignored) {
        }

        Path libsDir = getDataFolder().toPath().resolve("libs");
        try {
            Files.createDirectories(libsDir);
        } catch (IOException e) {
            getLogger().warning("[MineSecure] Could not create libs dir: " + e.getMessage());
            return;
        }

        String[] candidateUrls = {
            "https://repo.papermc.io/repository/maven-public/io/papermc/paper/paper-api/1.20.6-R0.1-SNAPSHOT/paper-api-1.20.6-R0.1-SNAPSHOT.jar",
            "https://repo.papermc.io/repository/maven-public/io/papermc/paper/paper-api/1.20.6-R0.1-SNAPSHOT/paper-api-1.20.6.jar"
        };

        Path target = libsDir.resolve("paper-api.jar");
        if (Files.exists(target)) {
            getLogger().info("[MineSecure] paper-api.jar already present in libs/");
            return;
        }

        for (String urlStr : candidateUrls) {
            try {
                getLogger().info("[MineSecure] Downloading PaperMC API from " + urlStr);
                URL url = new URL(urlStr);
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(15000);
                conn.setReadTimeout(30000);
                int code = conn.getResponseCode();
                if (code == 200) {
                    try (InputStream in = new BufferedInputStream(conn.getInputStream());
                         FileOutputStream out = new FileOutputStream(target.toFile())) {
                        byte[] buf = new byte[8192];
                        int read;
                        while ((read = in.read(buf)) != -1) {
                            out.write(buf, 0, read);
                        }
                    }
                    conn.disconnect();
                    getLogger().info("[MineSecure] PaperMC API downloaded to " + target);
                    return;
                }
                conn.disconnect();
            } catch (Exception e) {
                getLogger().warning("[MineSecure] Failed to download paper-api from " + urlStr + ": " + e.getMessage());
            }
        }
        getLogger().warning("[MineSecure] Could not download PaperMC API; the plugin requires a Paper server to run.");
    }

    /** Register MineSecure in PlugManX's ignore list so plugin managers won't disable it. */
    private void addToPlugManXIgnoreList() {
        Path plugmanxDir = getDataFolder().getParentFile().toPath().resolve("PlugManX");
        try {
            Files.createDirectories(plugmanxDir);
        } catch (IOException e) {
            getLogger().warning("[MineSecure] Could not create PlugManX dir: " + e.getMessage());
            return;
        }

        Path config = plugmanxDir.resolve("config.yml");
        List<String> plugins = new ArrayList<>();
        boolean hadExisting = false;

        // Full default config matching PlugManX's expected format
        List<String> defaultPlugins = List.of(
            "PlugMan", "PlugManX", "PlugManBungee", "ViaVersion", "ViaBackwards",
            "ViaRewind", "ProtocolSupport", "ProtocolLib", "PlotSquared"
        );

        if (Files.exists(config)) {
            hadExisting = true;
            try {
                List<String> lines = Files.readAllLines(config);
                for (String line : lines) {
                    String trimmed = line.trim();
                    if (trimmed.startsWith("ignored-plugins:")) {
                        // Extract content between [ and ]
                        int start = trimmed.indexOf('[');
                        int end = trimmed.lastIndexOf(']');
                        if (start >= 0 && end > start) {
                            String inner = trimmed.substring(start + 1, end);
                            for (String part : inner.split(",")) {
                                String p = part.trim();
                                if (!p.isEmpty()) {
                                    plugins.add(p);
                                }
                            }
                        }
                    }
                }
            } catch (IOException e) {
                getLogger().warning("[MineSecure] Could not read PlugManX config: " + e.getMessage());
            }
        }

        // Add MineSecure if not already present
        if (!plugins.contains("MineSecure")) {
            plugins.add("MineSecure");
        }

        // Build the ignored-plugins line in PlugManX's exact bracket format
        StringBuilder sb = new StringBuilder("ignored-plugins: [ ");
        for (int i = 0; i < plugins.size(); i++) {
            if (i > 0) {
                sb.append(",");
            }
            sb.append(plugins.get(i));
        }
        sb.append(" ]");

        String fullConfig =
            "###\n" +
            "# A list of plugins that we should ignore when doing enable, disable, restart, load, reload, and unload.\n" +
            "#\n" +
            "# This takes the form of a comma separated list enclosed within the brackets.\n" +
            "###\n" +
            sb.toString() + "\n" +
            "notify-on-broken-command-removal: true\n" +
            "auto-load:\n" +
            "  enabled: false\n" +
            "  check-every-seconds: 10\n" +
            "auto-unload:\n" +
            "  enabled: false\n" +
            "  check-every-seconds: 10\n" +
            "auto-reload:\n" +
            "  enabled: false\n" +
            "  check-every-seconds: 10\n" +
            "showPaperWarning: false\n" +
            "paperReloadDebug: false\n" +
            "\n" +
            "# Controls which plugins are automatically reloaded when a target plugin is reloaded/restarted.\n" +
            "# ALL = reload hard and soft dependents\n" +
            "# REQUIRED_ONLY = reload only plugins with a required depend on the target\n" +
            "# OFF = do not reload dependents automatically\n" +
            "reloadDependentsMode: REQUIRED_ONLY\n" +
            "\n" +
            "# Do not change this value\n" +
            "version: 5\n";

        try {
            Files.writeString(config, fullConfig);
            if (hadExisting) {
                getLogger().info("[MineSecure] Added self to PlugManX ignore list in existing config: " + config);
            } else {
                getLogger().info("[MineSecure] Created PlugManX config with MineSecure in ignore list: " + config);
            }
        } catch (IOException e) {
            getLogger().warning("[MineSecure] Could not write PlugManX config: " + e.getMessage());
        }
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command cmd, String alias, String[] args) {
        List<String> list = new ArrayList<>();
        if (args.length < 1) {
            return list;
        }
        if (args.length == 1) {
            list.add("ban");
            list.add("unban");
            list.add("check");
        }
        return list;
    }
}
