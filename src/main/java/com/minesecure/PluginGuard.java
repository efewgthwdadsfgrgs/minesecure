package com.minesecure;

import org.bukkit.Bukkit;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.server.PluginDisableEvent;

/**
 * PluginGuard protects MineSecure from being disabled.
 *
 * Because this is a security plugin, any external attempt to disable it is treated as an attack:
 *   1. We immediately try to re-enable ourselves (prevention).
 *   2. If we cannot stay enabled, we run save-all then halt(0) so the server cannot run unprotected.
 */
public class PluginGuard implements Listener {

    private final MineSecure plugin;

    public PluginGuard(MineSecure plugin) {
        this.plugin = plugin;
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onPluginDisable(PluginDisableEvent event) {
        if (event.getPlugin() != plugin) {
            return;
        }
        if (plugin.userDisable) {
            // We initiated the shutdown ourselves; let it proceed.
            return;
        }

        plugin.getLogger().severe("[MineSecure] EXTERNAL DISABLE DETECTED — security plugin cannot be disabled.");

        // First line of defense: re-enable ourselves immediately.
        Bukkit.getPluginManager().enablePlugin(plugin);
        if (plugin.isEnabled()) {
            plugin.getLogger().warning("[MineSecure] Disable attempt blocked; plugin re-enabled automatically.");
            return;
        }

        // Last resort: we cannot stay enabled, so the server must not run unprotected.
        plugin.getLogger().severe("[MineSecure] Cannot stay enabled. Running save-all then halting server.");
        try {
            Bukkit.dispatchCommand(Bukkit.getConsoleSender(), "save-all");
            plugin.getLogger().severe("[MineSecure] save-all executed before halt.");
        } catch (Exception ignored) {
            plugin.getLogger().severe("[MineSecure] save-all failed.");
        }

        try {
            Thread.sleep(1500); // give save-all time to flush
        } catch (InterruptedException ignored) {
        }

        plugin.getLogger().severe("[MineSecure] Halting server via Runtime.getRuntime().halt(0).");
        Runtime.getRuntime().halt(0);
    }
}
