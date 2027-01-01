package io.github.j0ey17.bypass.core;

import burp.api.montoya.persistence.Preferences;
import io.github.j0ey17.bypass.rules.RuleCatalog;

import java.util.Set;

/** Durable preferences backing the Settings / Catalogue tabs. */
public final class SettingsStore {

    private static final String P_SCAN_LEVEL = "scanLevel";
    private static final String P_SAFE_METHODS = "opt.safeMethods";
    private static final String P_SCOPE_ONLY = "opt.scopeOnly";
    private static final String P_COMBINATION_MODE = "opt.combinationMode";
    private static final String P_RATE = "rate";
    private static final String P_DELAY = "delayMs";
    private static final String P_MAX = "maxRequests";
    private static final String P_FINDINGS_VERTICAL = "ui.findings.verticalDivider";
    private static final String P_VIEWER_HORIZONTAL = "ui.viewer.horizontalDivider";

    private final Preferences preferences;

    public SettingsStore(Preferences preferences) {
        this.preferences = preferences;
    }

    private boolean getBoolean(String key, boolean fallback) {
        try {
            Boolean value = preferences.getBoolean(key);
            return value == null ? fallback : value;
        } catch (Exception e) {
            return fallback;
        }
    }

    private int getInt(String key, int fallback) {
        try {
            Integer value = preferences.getInteger(key);
            return value == null ? fallback : value;
        } catch (Exception e) {
            return fallback;
        }
    }

    public ScanConfig load() {
        ScanConfig defaults = ScanConfig.defaults();
        double rate = defaults.rate();
        try {
            String storedRate = preferences.getString(P_RATE);
            if (storedRate != null && !storedRate.isEmpty()) {
                rate = Double.parseDouble(storedRate.trim());
            }
        } catch (Exception ignored) {
            rate = defaults.rate();
        }
        if (Double.isNaN(rate) || Double.isInfinite(rate) || rate < 0) {
            rate = defaults.rate();
        }
        int delay = Math.max(0, getInt(P_DELAY, defaults.delayMs()));
        int max = Math.max(0, getInt(P_MAX, defaults.maxRequests()));
        ScanLevel level = defaults.scanLevel();
        try {
            String storedLevel = preferences.getString(P_SCAN_LEVEL);
            if (storedLevel != null && !storedLevel.isEmpty()) {
                level = ScanLevel.fromId(storedLevel);
            }
        } catch (Exception ignored) {
        }
        CombinationMode mode = CombinationMode.SINGLE;
        try {
            String storedMode = preferences.getString(P_COMBINATION_MODE);
            if (storedMode != null) {
                mode = CombinationMode.fromId(storedMode);
            }
        } catch (Exception ignored) {
        }
        return new ScanConfig(
                level,
                getBoolean(P_SAFE_METHODS, defaults.safeMethods()),
                getBoolean(P_SCOPE_ONLY, defaults.scopeOnly()),
                mode, rate, delay, max);
    }

    public void save(ScanConfig config) {
        try {
            preferences.setString(P_SCAN_LEVEL, config.scanLevel().id());
            preferences.setBoolean(P_SAFE_METHODS, config.safeMethods());
            preferences.setBoolean(P_SCOPE_ONLY, config.scopeOnly());
            preferences.setString(P_COMBINATION_MODE, config.combinationMode().id());
            preferences.setString(P_RATE, String.valueOf(config.rate()));
            preferences.setInteger(P_DELAY, config.delayMs());
            preferences.setInteger(P_MAX, config.maxRequests());
        } catch (Exception ignored) {
            // Preferences failures must not break scanning.
        }
    }

    public int loadInt(String key, int fallback) {
        return getInt(key, fallback);
    }

    public void saveInt(String key, int value) {
        try {
            preferences.setInteger(key, value);
        } catch (Exception ignored) {
        }
    }

    public static String findingsVerticalDividerKey() {
        return P_FINDINGS_VERTICAL;
    }

    public static String viewerHorizontalDividerKey() {
        return P_VIEWER_HORIZONTAL;
    }

    public static Set<String> allTransformIds() {
        return RuleCatalog.bundled().allTransformIds();
    }
}
