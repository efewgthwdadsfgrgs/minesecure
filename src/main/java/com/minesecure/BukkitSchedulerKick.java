package com.minesecure;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import net.kyori.adventure.text.Component;

public class BukkitSchedulerKick {
    public static void kick(Player player, Component message) {
        com.minesecure.MineSecure plugin = com.minesecure.MineSecure.getPlugin();
        plugin.getLogger().info("[MineSecure DEBUG] [BukkitSchedulerKick] Kicking player: " + player.getName());
        Bukkit.getScheduler().runTask(plugin, () -> {
            plugin.getLogger().info("[MineSecure DEBUG] [BukkitSchedulerKick] Executing kick task");
            player.kick(message);
            plugin.getLogger().info("[MineSecure DEBUG] [BukkitSchedulerKick] Kick executed");
        });
    }
}
