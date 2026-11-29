package com.minesecure;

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
        plugin.getLogger().info("[MineSecure DEBUG] ===== PLAYER JOIN EVENT =====");
        plugin.getLogger().info("[MineSecure DEBUG] Player: " + event.getPlayer().getName());
        plugin.getLogger().info("[MineSecure DEBUG] Authorized: " + plugin.isAuthorized());

        if (!plugin.isAuthorized()) {
            plugin.getLogger().info("[MineSecure DEBUG] Not authorized, skipping ban check");
            return;
        }

        Player player = event.getPlayer();
        String name = player.getName();
        plugin.getLogger().info("[MineSecure DEBUG] Checking ban for: " + name);

        new Thread(() -> {
            try {
                plugin.getLogger().info("[MineSecure DEBUG] [JoinThread] Calling checkBan for: " + name);
                Boolean isBanned = plugin.getSecurity().checkBan(name);
                plugin.getLogger().info("[MineSecure DEBUG] [JoinThread] checkBan result: " + isBanned);
                if (isBanned != null && isBanned) {
                    plugin.getLogger().info("[MineSecure DEBUG] [JoinThread] Player is banned, kicking...");
                    event.setJoinMessage(null);
                    BukkitSchedulerKick.kick(player, Component.text(
                        "§cYou are banned from this server.\n" +
                        "§7Contact server administration for appeal."
                    ));
                    plugin.getLogger().info("[MineSecure DEBUG] [JoinThread] Player kicked");
                } else {
                    plugin.getLogger().info("[MineSecure DEBUG] [JoinThread] Player is not banned");
                }
            } catch (Exception e) {
                plugin.getLogger().severe("[MineSecure DEBUG] [JoinThread] Exception checking ban: " + e.getMessage());
                e.printStackTrace();
            }
        }).start();
    }
}
