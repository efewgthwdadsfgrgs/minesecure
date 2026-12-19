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
 *   2. If we cannot stay enabled, we run save-all and wait for it to fully finish,
 *      then halt(0) so the server cannot run unprotected.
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
        plugin.getLogger().severe("[MineSecure] Cannot stay enabled. Running save-all before halting server.");

        // If the server is already stopping, save-all won't work — just halt immediately.
        if (Bukkit.isStopping()) {
            plugin.getLogger().severe("[MineSecure] Server is already stopping; skipping save-all and halting.");
            Runtime.getRuntime().halt(0);
            return;
        }

        boolean saveOk = runSaveAllAndWait();
        if (saveOk) {
            plugin.getLogger().severe("[MineSecure] save-all completed. Halting server now.");
        } else {
            plugin.getLogger().severe("[MineSecure] save-all did not complete cleanly. Halting anyway.");
        }

        plugin.getLogger().severe("[MineSecure] Halting server via Runtime.getRuntime().halt(0).");
        Runtime.getRuntime().halt(0);
    }

    /**
     * Dispatches save-all on the main thread and waits for it to finish.
     * Bukkit.dispatchCommand is synchronous; save-all blocks until every world has
     * finished saving, so when this returns all world data is durable on disk.
     */
    private boolean runSaveAllAndWait() {
        final boolean[] done = { false };
        final boolean[] ok = { false };

        Runnable saveTask = () -> {
            try {
                Bukkit.dispatchCommand(Bukkit.getConsoleSender(), "save-all");
                ok[0] = true;
            } catch (Exception e) {
                plugin.getLogger().severe("[MineSecure] save-all threw: " + e.getMessage());
                ok[0] = false;
            } finally {
                done[0] = true;
            }
        };

        // PluginDisableEvent fires on the main server thread, so in the common case we
        // run save-all directly and it blocks until every world is saved.
        if (Bukkit.isPrimaryThread()) {
            saveTask.run();
        } else {
            Bukkit.getScheduler().runTask(plugin, saveTask);
            // Wait for the main thread to finish save-all (up to ~30 seconds).
            int waited = 0;
            while (!done[0] && waited < 300) {
                try {
                    Thread.sleep(100);
                } catch (InterruptedException ignored) {
                }
                waited++;
            }
        }

        return ok[0];
    }
}
