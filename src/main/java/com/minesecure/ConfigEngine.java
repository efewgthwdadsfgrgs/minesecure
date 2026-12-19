package com.minesecure;

import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.plugin.java.JavaPlugin;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * ConfigEngine checks and repairs config.yml on startup.
 *
 * It ensures every expected config key exists with the correct type and a
 * sensible default. If anything is missing or wrong it is fixed in memory and
 * the config is saved to disk. This prevents a misconfigured or partially
 * deleted config.yml from breaking the plugin.
 */
public class ConfigEngine {

    private final JavaPlugin plugin;

    // Path -> expected default value
    private static final Map<String, Object> DEFAULTS = new LinkedHashMap<>();

    static {
        DEFAULTS.put("security.endpoint", "https://minesecure.onrender.com");
        DEFAULTS.put("security.debug", false);
        DEFAULTS.put("security.restartHookUrl", "");
        DEFAULTS.put("updates.branch", "stable");
    }

    public ConfigEngine(JavaPlugin plugin) {
        this.plugin = plugin;
    }

    /**
     * Walk every expected key, fix anything missing or wrong-typed, and save
     * if anything changed. Returns the number of fixes applied.
     */
    public int checkAndFix() {
        int fixes = 0;
        plugin.saveDefaultConfig(); // ensure file exists

        for (Map.Entry<String, Object> entry : DEFAULTS.entrySet()) {
            String path = entry.getKey();
            Object expectedDefault = entry.getValue();

            if (!plugin.getConfig().contains(path)) {
                plugin.getConfig().set(path, expectedDefault);
                plugin.getLogger().info("[MineSecure CONFIG] Added missing key '" + path + "' = " + expectedDefault);
                fixes++;
                continue;
            }

            Object current = plugin.getConfig().get(path);
            if (!typeMatches(current, expectedDefault)) {
                Object before = current;
                plugin.getConfig().set(path, expectedDefault);
                plugin.getLogger().warning("[MineSecure CONFIG] Fixed wrong-typed key '" + path + "': "
                        + before + " (" + (before == null ? "null" : before.getClass().getSimpleName()) + ") -> "
                        + expectedDefault + " (" + expectedDefault.getClass().getSimpleName() + ")");
                fixes++;
            }
        }

        if (fixes > 0) {
            plugin.saveConfig();
            plugin.getLogger().info("[MineSecure CONFIG] Applied " + fixes + " fix(es) and saved config.yml");
        } else {
            plugin.getLogger().info("[MineSecure CONFIG] config.yml is valid — no changes needed");
        }

        return fixes;
    }

    /** Returns true if the current value matches the expected type of the default. */
    private static boolean typeMatches(Object current, Object expectedDefault) {
        if (current == null) {
            return false;
        }
        if (expectedDefault instanceof String) {
            return current instanceof String;
        }
        if (expectedDefault instanceof Boolean) {
            return current instanceof Boolean;
        }
        if (expectedDefault instanceof Integer) {
            return current instanceof Integer;
        }
        if (expectedDefault instanceof Long) {
            return current instanceof Long;
        }
        if (expectedDefault instanceof Double) {
            return current instanceof Double;
        }
        return true; // unknown types: accept as-is
    }

    /**
     * Convenience: read a config value with fallback to the engine default.
     */
    public static String getString(JavaPlugin plugin, String path) {
        String def = (String) DEFAULTS.get(path);
        if (def == null) {
            return "";
        }
        return plugin.getConfig().getString(path, def);
    }

    public static boolean getBoolean(JavaPlugin plugin, String path) {
        Object def = DEFAULTS.get(path);
        boolean b = def instanceof Boolean && (Boolean) def;
        return plugin.getConfig().getBoolean(path, b);
    }

    public static ConfigurationSection getSection(JavaPlugin plugin, String path) {
        return plugin.getConfig().getConfigurationSection(path);
    }
}
