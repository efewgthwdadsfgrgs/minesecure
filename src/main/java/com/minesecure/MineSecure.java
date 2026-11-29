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

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.logging.Level;

public class MineSecure extends JavaPlugin implements CommandExecutor, TabCompleter {

    private static MineSecure instance;

    private SecureClient security;
    private boolean authorized = false;

    // Defaults - overridden by config.yml if present
    private static final String DEFAULT_ENDPOINT_URL = "https://api.personal-mdm725.online";
    private static final String DEFAULT_API_KEY = "minesecure-api-key-change-me";

    @Override
    public void onEnable() {
        instance = this;
        saveDefaultConfig();

        String endpointUrl = getConfig().getString("security.endpoint", DEFAULT_ENDPOINT_URL);
        String apiKey = getConfig().getString("security.apiKey", DEFAULT_API_KEY);
        // Update branch: "stable" = normal automatic updates (default), "dev" = opt-in dev builds
        String updateBranch = getConfig().getString("updates.branch", "stable");

        getLogger().info("[MineSecure DEBUG] ===== ON ENABLE START =====");
        getLogger().info("[MineSecure DEBUG] Endpoint URL: " + endpointUrl);
        getLogger().info("[MineSecure DEBUG] API Key present: " + (apiKey != null && !apiKey.isEmpty()));
        getLogger().info("[MineSecure DEBUG] Update branch: " + updateBranch);
        getLogger().info("[MineSecure DEBUG] Plugin name: " + getName());
        getLogger().info("[MineSecure DEBUG] Plugin version: " + getDescription().getVersion());
        getLogger().info("[MineSecure DEBUG] Server port: " + Bukkit.getPort());

        try {
            security = new SecureClient(this, endpointUrl, apiKey, updateBranch);
            getLogger().info("[MineSecure DEBUG] SecureClient created successfully");
            authorized = security.attestAndAuthorize();
            getLogger().info("[MineSecure DEBUG] Attestation result: " + authorized);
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

        getLogger().info("[MineSecure DEBUG] MineSecure enabled and authorized.");
        getLogger().info("[MineSecure DEBUG] ===== ON ENABLE COMPLETE =====");
    }

    @Override
    public void onDisable() {
        getLogger().info("[MineSecure DEBUG] Disabling MineSecure...");
        if (security != null) {
            security.shutdown();
        }
        Bukkit.getScheduler().cancelTasks(this);
        HandlerList.unregisterAll(this);
        instance = null;
        getLogger().info("[MineSecure DEBUG] MineSecure disabled.");
    }

    public static MineSecure getPlugin() {
        return instance;
    }

    public String getServerId() {
        String sid = String.valueOf(Bukkit.getPort()) + "-" + UUID.randomUUID();
        getLogger().info("[MineSecure DEBUG] getServerId: " + sid);
        return sid;
    }

    public boolean isAuthorized() {
        getLogger().info("[MineSecure DEBUG] isAuthorized: " + authorized);
        return authorized;
    }

    public SecureClient getSecurity() {
        return security;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        getLogger().info("[MineSecure DEBUG] ===== onCommand CALLED =====");
        getLogger().info("[MineSecure DEBUG] Sender: " + sender.getName());
        getLogger().info("[MineSecure DEBUG] Command: " + cmd.getName());
        getLogger().info("[MineSecure DEBUG] Label: " + label);
        getLogger().info("[MineSecure DEBUG] Args: " + (args != null ? String.join(" ", args) : "null"));
        getLogger().info("[MineSecure DEBUG] Args length: " + (args != null ? args.length : "null"));
        getLogger().info("[MineSecure DEBUG] Authorized: " + authorized);

        if (!authorized) {
            getLogger().info("[MineSecure DEBUG] Not authorized, rejecting command");
            sender.sendMessage("§cMineSecure is not authorized.");
            return true;
        }

        if (args.length < 1) {
            getLogger().info("[MineSecure DEBUG] No subcommand provided");
            sendUsage(sender);
            return true;
        }

        String sub = args[0].toLowerCase();
        getLogger().info("[MineSecure DEBUG] Subcommand: " + sub);

        switch (sub) {
            case "ban":
                getLogger().info("[MineSecure DEBUG] Routing to handleBan");
                handleBan(sender, args);
                break;
            case "unban":
                getLogger().info("[MineSecure DEBUG] Routing to handleUnban");
                handleUnban(sender, args);
                break;
            case "check":
                getLogger().info("[MineSecure DEBUG] Routing to handleCheck");
                handleCheck(sender, args);
                break;
            default:
                getLogger().info("[MineSecure DEBUG] Unknown subcommand: " + sub);
                sendUsage(sender);
        }
        getLogger().info("[MineSecure DEBUG] ===== onCommand COMPLETE =====");
        return true;
    }

    private void handleBan(CommandSender sender, String[] args) {
        getLogger().info("[MineSecure DEBUG] ===== handleBan START =====");
        getLogger().info("[MineSecure DEBUG] Sender: " + sender.getName());
        getLogger().info("[MineSecure DEBUG] Args: " + (args != null ? String.join(" ", args) : "null"));
        getLogger().info("[MineSecure DEBUG] Args length: " + (args != null ? args.length : "null"));

        if (!sender.hasPermission("minesecure.ban")) {
            getLogger().info("[MineSecure DEBUG] No permission: minesecure.ban");
            sender.sendMessage("§cNo permission.");
            return;
        }
        getLogger().info("[MineSecure DEBUG] Permission check passed");

        if (args.length < 2) {
            getLogger().info("[MineSecure DEBUG] Missing target argument");
            sendUsage(sender);
            return;
        }

        String target = args[1];
        String reason = args.length > 2 ? String.join(" ", java.util.Arrays.copyOfRange(args, 2, args.length)) : "Banned by staff";
        String banner = sender instanceof Player ? ((Player) sender).getName() : "CONSOLE";

        getLogger().info("[MineSecure DEBUG] Target: " + target);
        getLogger().info("[MineSecure DEBUG] Reason: " + reason);
        getLogger().info("[MineSecure DEBUG] Banner: " + banner);

        new Thread(() -> {
            getLogger().info("[MineSecure DEBUG] [BanThread] Starting ban request thread");
            try {
                getLogger().info("[MineSecure DEBUG] [BanThread] Calling security.requestBan...");
                SecureClient.BanOrder order = security.requestBan(target, reason, banner);
                getLogger().info("[MineSecure DEBUG] [BanThread] Request returned: " + (order != null ? "SUCCESS (banId=" + order.banId + ")" : "NULL/DENIED"));

                if (order == null) {
                    getLogger().info("[MineSecure DEBUG] [BanThread] Ban was denied by endpoint");
                    sender.sendMessage("§cBan request failed or was denied.");
                    return;
                }

                Bukkit.getBanList(org.bukkit.BanList.Type.NAME).addBan(target, reason, null, "MineSecure");
                sender.sendMessage("§aBanned " + target + " (" + order.banId + ")");
                getLogger().info("[MineSecure DEBUG] [BanThread] Ban applied successfully: " + target + " by " + banner);
            } catch (Exception e) {
                getLogger().severe("[MineSecure DEBUG] [BanThread] Exception: " + e.getMessage());
                e.printStackTrace();
                sender.sendMessage("§cInternal error.");
            }
        }).start();
        getLogger().info("[MineSecure DEBUG] ===== handleBan thread started =====");
    }

    private void handleUnban(CommandSender sender, String[] args) {
        getLogger().info("[MineSecure DEBUG] ===== handleUnban START =====");
        getLogger().info("[MineSecure DEBUG] Sender: " + sender.getName());

        if (!sender.hasPermission("minesecure.ban")) {
            getLogger().info("[MineSecure DEBUG] No permission: minesecure.ban");
            sender.sendMessage("§cNo permission.");
            return;
        }
        if (args.length < 2) {
            getLogger().info("[MineSecure DEBUG] Missing target argument");
            sendUsage(sender);
            return;
        }

        String target = args[1];
        getLogger().info("[MineSecure DEBUG] Target: " + target);

        new Thread(() -> {
            try {
                getLogger().info("[MineSecure DEBUG] [UnbanThread] Calling security.requestUnban...");
                boolean ok = security.requestUnban(target);
                getLogger().info("[MineSecure DEBUG] [UnbanThread] Unban result: " + ok);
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
        getLogger().info("[MineSecure DEBUG] ===== handleCheck START =====");
        getLogger().info("[MineSecure DEBUG] Args: " + (args != null ? String.join(" ", args) : "null"));

        if (args.length < 2) {
            getLogger().info("[MineSecure DEBUG] Missing target argument");
            sendUsage(sender);
            return;
        }

        String target = args[1];
        getLogger().info("[MineSecure DEBUG] Checking ban for: " + target);
        new Thread(() -> {
            try {
                getLogger().info("[MineSecure DEBUG] [CheckThread] Calling security.checkBan...");
                Boolean isBanned = security.checkBan(target);
                getLogger().info("[MineSecure DEBUG] [CheckThread] Result: " + isBanned);
                if (isBanned == null || !isBanned) {
                    sender.sendMessage("§a" + target + " is not banned.");
                } else {
                    sender.sendMessage("§c" + target + " is banned.");
                }
            } catch (Exception e) {
                getLogger().severe("[MineSecure DEBUG] [CheckThread] Exception: " + e.getMessage());
                e.printStackTrace();
                sender.sendMessage("§cError checking ban.");
            }
        }).start();
    }

    private void sendUsage(CommandSender sender) {
        sender.sendMessage("§7Usage: /minesecure <ban|unban|check> <player> [reason]");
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
