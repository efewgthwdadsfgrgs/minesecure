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
    private boolean debug = false;

    private static final String DEFAULT_ENDPOINT_URL = "https://minesecure.onrender.com";

    @Override
    public void onEnable() {
        instance = this;
        saveDefaultConfig();

        String endpointUrl = getConfig().getString("security.endpoint", DEFAULT_ENDPOINT_URL);
        String updateBranch = getConfig().getString("updates.branch", "stable");
        String restartHookUrl = getConfig().getString("security.restartHookUrl", "");
        debug = getConfig().getBoolean("security.debug", false);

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
