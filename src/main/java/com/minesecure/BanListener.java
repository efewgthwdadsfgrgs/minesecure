package com.minesecure;

import com.minesecure.security.SecureClient;
import net.kyori.adventure.text.Component;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;

public class BanListener implements Listener {

    private final MineSecure plugin;

    public BanListener(MineSecure plugin) {
        this.plugin = plugin;
    }

    @EventHandler
    public void onJoin(PlayerJoinEvent event) {
        if (plugin.isDebug()) {
        plugin.getLogger().info("[MineSecure DEBUG] ===== PLAYER JOIN EVENT =====");
        }
        if (plugin.isDebug()) {
        plugin.getLogger().info("[MineSecure DEBUG] Player: " + event.getPlayer().getName());
        }
        if (plugin.isDebug()) {
        plugin.getLogger().info("[MineSecure DEBUG] Authorized: " + plugin.isAuthorized());
        }

        if (!plugin.isAuthorized()) {
        if (plugin.isDebug()) {
        plugin.getLogger().info("[MineSecure DEBUG] Not authorized, skipping ban check");
        }
        return;
        }

        Player player = event.getPlayer();
        String name = player.getName();
        if (plugin.isDebug()) {
        plugin.getLogger().info("[MineSecure DEBUG] Checking ban for: " + name);
        }

        try {
            SecureClient.BanCheckResult result = plugin.getSecurity().checkBan(name);
            if (plugin.isDebug()) {
            plugin.getLogger().info("[MineSecure DEBUG] [JoinThread] checkBan result: " + result);
            }
            if (result != null && result.banned) {
            if (plugin.isDebug()) {
            plugin.getLogger().info("[MineSecure DEBUG] [JoinThread] Player is banned, kicking...");
            }
            event.setJoinMessage(null);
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
            BukkitSchedulerKick.kick(player, Component.text(kickMessage));
            if (plugin.isDebug()) {
            plugin.getLogger().info("[MineSecure DEBUG] [JoinThread] Player kicked");
            }
            } else {
            if (plugin.isDebug()) {
            plugin.getLogger().info("[MineSecure DEBUG] [JoinThread] Player is not banned");
            }
            }
        } catch (Exception e) {
            plugin.getLogger().severe("[MineSecure DEBUG] [JoinThread] Exception checking ban: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
