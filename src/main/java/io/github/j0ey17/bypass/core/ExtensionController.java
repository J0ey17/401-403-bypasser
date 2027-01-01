package io.github.j0ey17.bypass.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import io.github.j0ey17.bypass.model.RequestTemplate;
import io.github.j0ey17.bypass.model.ResultRecord;
import io.github.j0ey17.bypass.model.RetainedMessage;
import io.github.j0ey17.bypass.run.RunJson;
import io.github.j0ey17.bypass.run.RunStatus;
import io.github.j0ey17.bypass.run.RunStore;
import io.github.j0ey17.bypass.run.ScanRun;
import io.github.j0ey17.bypass.ui.CatalogueWindow;
import io.github.j0ey17.bypass.ui.CreditsWindow;
import io.github.j0ey17.bypass.ui.MainPanel;
import io.github.j0ey17.bypass.ui.SettingsPanel;
import io.github.j0ey17.bypass.ui.UiDialogs;

import javax.swing.SwingUtilities;
import java.awt.Component;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Bridges the Swing UI, context menu, scan engine, run history and settings. */
public final class ExtensionController {

    private final MontoyaApi api;
    private final SettingsStore settingsStore;
    private final ScanEngine engine;
    private final RunStore runStore;
    private final SettingsPanel settingsPanel;
    private final List<RequestTemplate> queue = new ArrayList<>();
    private MainPanel mainPanel;
    private CatalogueWindow catalogueWindow;
    private CreditsWindow creditsWindow;
    private volatile boolean queueDedupeEnabled = false;
    private volatile ScanRun activeRun;

    public ExtensionController(MontoyaApi api, SettingsStore settingsStore) {
        this.api = api;
        this.settingsStore = settingsStore;
        this.engine = new ScanEngine(api);
        this.runStore = new RunStore(api);
        this.settingsPanel = new SettingsPanel(() -> {
        });
        this.settingsPanel.load(settingsStore.load());
        this.settingsPanel.saveButton().addActionListener(e -> saveSettingsFromPanel());
        this.settingsPanel.resetButton().addActionListener(e -> {
            ScanConfig defaults = ScanConfig.defaults();
            this.settingsPanel.load(defaults);
            settingsStore.save(defaults);
        });
    }

    public SettingsPanel settingsPanel() {
        return settingsPanel;
    }

    public void saveSettingsFromPanel() {
        try {
            ScanConfig config = settingsPanel.readConfig();
            settingsPanel.load(config);
            settingsStore.save(config);
        } catch (IllegalArgumentException e) {
            UiDialogs.warn(api, mainPanel, e.getMessage(), "Invalid settings");
        }
    }

    public void setMainPanel(MainPanel mainPanel) {
        this.mainPanel = mainPanel;
    }

    public boolean isRunning() {
        return engine.isRunning();
    }

    public List<RequestTemplate> queueSnapshot() {
        return List.copyOf(queue);
    }

    public List<ScanRun> runsSnapshot() {
        return runStore.runsSnapshot();
    }

    public ScanRun selectedRun() {
        return runStore.selectedRun();
    }

    public Long selectedRunId() {
        return runStore.selectedRunId();
    }

    public void selectRun(long id) {
        runStore.selectRun(id);
        if (mainPanel != null) {
            mainPanel.showSelectedRun(runStore.selectedRun());
        }
    }

    public void deleteRun(long id) {
        if (engine.isRunning()) {
            UiDialogs.warn(api, mainPanel, "Stop the scan first.", "Authorization-Check Engine");
            return;
        }
        runStore.deleteRun(id);
        if (mainPanel != null) {
            mainPanel.onRunsChanged(runStore.runsSnapshot(), runStore.selectedRunId());
            mainPanel.showSelectedRun(runStore.selectedRun());
        }
    }

    public void clearAllRuns() {
        if (engine.isRunning()) {
            UiDialogs.warn(api, mainPanel, "Stop the scan first.", "Authorization-Check Engine");
            return;
        }
        runStore.clearAll();
        if (mainPanel != null) {
            mainPanel.onRunsChanged(runStore.runsSnapshot(), null);
            mainPanel.showSelectedRun(null);
        }
    }

    public void renameRun(long id, String name) {
        runStore.renameRun(id, name);
        if (mainPanel != null) {
            mainPanel.onRunsChanged(runStore.runsSnapshot(), runStore.selectedRunId());
        }
    }

    public RetainedMessage getRetained(int rowNumber) {
        ScanRun run = runStore.selectedRun();
        if (run == null) {
            return null;
        }
        runStore.ensureMessages(run);
        return run.retainedForRow(rowNumber);
    }

    public ResultRecord resultForRow(int rowNumber) {
        ScanRun run = runStore.selectedRun();
        return run == null ? null : run.resultForRow(rowNumber);
    }

    public Integer baselineRowFor(int rowNumber) {
        ScanRun run = runStore.selectedRun();
        return run == null ? null : run.baselineRowFor(rowNumber);
    }

    public String defaultRunName(List<RequestTemplate> templates) {
        if (templates != null && !templates.isEmpty()) {
            RequestTemplate first = templates.get(0);
            String origin = first.origin();
            String target = origin.isEmpty() ? first.url() : origin;
            if (templates.size() > 1) {
                return target + " +" + (templates.size() - 1) + " more";
            }
            return first.method() + " " + target;
        }
        return "Run";
    }

    public void openCatalogue() {
        if (catalogueWindow == null) {
            catalogueWindow = new CatalogueWindow(api, settingsStore);
        }
        catalogueWindow.showWindow();
    }

    public void openCredits() {
        if (creditsWindow == null) {
            creditsWindow = new CreditsWindow(api, settingsStore);
        }
        creditsWindow.showWindow();
    }

    public void setSettingsInputsEnabled(boolean enabled) {
        settingsPanel.setInputsEnabled(enabled);
    }

    /** Optional queue-only dedupe: when enabled, new pushes are skipped if METHOD + URL already exists. */
    public void setQueueDedupeEnabled(boolean enabled) {
        this.queueDedupeEnabled = enabled;
    }

    public boolean isQueueDedupeEnabled() {
        return queueDedupeEnabled;
    }

    public void enqueue(Component parent, List<HttpRequestResponse> selected) {
        if (selected == null || selected.isEmpty()) {
            return;
        }
        List<RequestTemplate> templates = new ArrayList<>();
        int invalid = 0;
        for (HttpRequestResponse exchange : selected) {
            try {
                if (exchange == null || exchange.request() == null) {
                    invalid++;
                    continue;
                }
                templates.add(RequestTemplate.fromHttpRequest(exchange.request()));
            } catch (Exception e) {
                invalid++;
                api.logging().logToError("Failed to convert selected request to template", e);
            }
        }
        enqueueTemplates(parent, templates, invalid, selected.size());
    }

    /** Queues already-captured immutable templates (safe for context-menu lifetime). */
    public void enqueueTemplates(Component parent, List<RequestTemplate> templates,
                                 int invalidCount, int selectedCount) {
        if (engine.isRunning()) {
            UiDialogs.warn(api, parent, "Stop the scan first.", "Authorization-Check Engine");
            return;
        }
        if (selectedCount <= 0) {
            return;
        }
        Set<String> existingKeys = new HashSet<>();
        if (queueDedupeEnabled) {
            for (RequestTemplate template : queue) {
                existingKeys.add(template.queueKey());
            }
        }
        int added = 0;
        int duplicates = 0;
        for (RequestTemplate template : templates == null ? List.<RequestTemplate>of() : templates) {
            if (template == null) {
                invalidCount++;
                continue;
            }
            boolean duplicate = queueDedupeEnabled && !existingKeys.add(template.queueKey());
            if (!duplicate) {
                queue.add(template);
                added++;
            } else {
                duplicates++;
                api.logging().logToOutput("Skipped duplicate queue request (METHOD + URL): "
                        + template.method() + " " + template.url());
            }
        }
        int skipped = duplicates + Math.max(0, invalidCount);
        String summary = queueDedupeEnabled
                ? "Selected " + selectedCount + ": queued " + added
                + ", duplicates " + duplicates + ", invalid " + invalidCount
                : "Selected " + selectedCount + ": queued " + added
                + ", invalid " + invalidCount + " (queue dedupe off)";
        if (mainPanel != null) {
            mainPanel.refreshQueue(queueSnapshot());
            mainPanel.setStatus("Queued " + added + "/" + selectedCount + " selected"
                    + (skipped > 0 ? " · skipped " + skipped
                    + " (duplicates " + duplicates + ", invalid " + invalidCount + ")" : ""));
        }
        api.logging().logToOutput(summary);
        if (added == 0 || invalidCount > 0) {
            UiDialogs.info(api, parent, summary, "Authorization-Check Engine");
        }
    }

    public void removeQueueRows(List<Integer> modelRows) {
        if (engine.isRunning()) {
            UiDialogs.warn(api, mainPanel, "Stop the scan first.", "Authorization-Check Engine");
            return;
        }
        if (modelRows == null || modelRows.isEmpty()) {
            UiDialogs.info(api, mainPanel, "Select one or more rows first.", "Authorization-Check Engine");
            return;
        }
        Set<Integer> unique = new java.util.TreeSet<>(java.util.Collections.reverseOrder());
        unique.addAll(modelRows);
        for (int index : unique) {
            if (index >= 0 && index < queue.size()) {
                queue.remove(index);
            }
        }
        if (mainPanel != null) {
            mainPanel.refreshQueue(queueSnapshot());
        }
    }

    public void clearQueue() {
        if (engine.isRunning()) {
            UiDialogs.warn(api, mainPanel, "Stop the scan first.", "Authorization-Check Engine");
            return;
        }
        queue.clear();
        if (mainPanel != null) {
            mainPanel.refreshQueue(queueSnapshot());
            mainPanel.setStatus("Queue cleared");
        }
    }

    public void saveSettings(ScanConfig config) {
        if (config != null) {
            settingsStore.save(config);
        }
    }

    public void showEstimate(Component parent) {
        if (queue.isEmpty()) {
            UiDialogs.info(api, parent, "Queue is empty.", "Estimate");
            return;
        }
        ScanConfig config;
        try {
            config = settingsPanel.readConfig();
        } catch (IllegalArgumentException e) {
            UiDialogs.warn(api, parent, e.getMessage(), "Invalid settings");
            return;
        }
        int total = ScanEngine.countPlan(queue, config);
        String rateText = config.rate() <= 0 ? "unlimited" : config.rate() + " req/sec";
        String eta = "unlimited";
        if (config.rate() > 0 || config.delayMs() > 0) {
            double interval = (config.rate() > 0 ? 1.0 / config.rate() : 0.0)
                    + config.delayMs() / 1000.0;
            eta = formatDuration(total * interval);
        }
        UiDialogs.info(api, parent,
                "Estimated requests: " + total + "\nRate: " + rateText
                        + "\nDelay: " + config.delayMs() + " ms\nETA: " + eta,
                "Estimate");
    }

    private String formatDuration(double seconds) {
        long totalSeconds = Math.round(seconds);
        if (totalSeconds < 60) {
            return totalSeconds + "s";
        }
        long minutes = totalSeconds / 60;
        long remaining = totalSeconds % 60;
        if (minutes < 60) {
            return String.format("%dm %02ds", minutes, remaining);
        }
        long hours = minutes / 60;
        long remMinutes = minutes % 60;
        return String.format("%dh %02dm", hours, remMinutes);
    }

    public void runScan(Component parent) {
        if (engine.isRunning()) {
            return;
        }
        List<RequestTemplate> templates = queueSnapshot();
        if (templates.isEmpty()) {
            UiDialogs.info(api, parent, "Queue is empty.", "Authorization-Check Engine");
            return;
        }
        ScanConfig config;
        try {
            config = settingsPanel.readConfig();
        } catch (IllegalArgumentException e) {
            UiDialogs.warn(api, parent, e.getMessage(), "Invalid settings");
            return;
        }
        if (config.combinationMode() == CombinationMode.FULL && config.maxRequests() <= 0) {
            UiDialogs.warn(api, parent,
                    "Full combinations can generate an exponential number of requests. "
                            + "Set a non-zero Max requests cap in Settings before running.",
                    "Invalid combination mode");
            return;
        }
        int total = ScanEngine.countPlan(templates, config);
        if (total <= 0) {
            UiDialogs.info(api, parent, "No requests would be sent.", "Authorization-Check Engine");
            return;
        }
        Set<String> origins = new LinkedHashSet<>();
        for (RequestTemplate template : templates) {
            if (!template.origin().isEmpty()) {
                origins.add(template.origin());
            }
        }
        List<String> warnings = new ArrayList<>();
        if (config.probesEnabled()) {
            warnings.add("Sensitive-path probes are ENABLED (In-Depth Scan): "
                    + io.github.j0ey17.bypass.payload.FrameworkProbes.PROBES.size()
                    + " unique paths plus 2 baselines per origin across "
                    + origins.size() + " origin(s).");
        }
        if (!config.safeMethods()) {
            warnings.add("Unsafe HTTP verbs are ENABLED (PUT/PATCH/DELETE/CONNECT/...).");
        }
        if (config.combinationMode() != CombinationMode.SINGLE) {
            warnings.add("Segment combination mode: " + config.combinationMode().label()
                    + " (estimate is an upper bound before sending).");
        }
        if (config.rate() <= 0 && config.delayMs() <= 0) {
            warnings.add("Rate limiting is DISABLED (rate=0, delay=0).");
        }
        if (!config.scopeOnly()) {
            warnings.add("Scope enforcement is DISABLED; out-of-scope requests may be sent.");
        }
        String warningText = warnings.isEmpty() ? "No special warnings." : String.join("\n", warnings);
        String message = "About to send up to " + total + " HTTP requests.\n"
                + "Queued requests: " + templates.size() + "\n"
                + "Origins: " + origins.size() + "\n"
                + "Scope-only: " + (config.scopeOnly() ? "yes" : "no") + "\n"
                + "Safe methods only: " + (config.safeMethods() ? "yes" : "no") + "\n\n"
                + warningText + "\n\n"
                + "Only proceed against systems you are authorized to test. Continue?";
        if (!UiDialogs.confirm(api, parent, message, "Confirm authorized testing")) {
            return;
        }
        settingsStore.save(config);
        ScanRun run = runStore.createRun(defaultRunName(templates), config.summary(),
                RunJson.encodeConfig(config), total);
        activeRun = run;
        if (mainPanel != null) {
            mainPanel.onRunStarted(run);
            mainPanel.setRunningState(true, total);
        }
        boolean started = engine.start(templates, config, run, new UiScanListener(run));
        if (!started) {
            runStore.finishRun(run, RunStatus.FAILED, "Could not start scan (already running)");
            if (mainPanel != null) {
                mainPanel.setRunningState(false, 0);
                mainPanel.onRunFinished(run, "Scan failed: already running");
            }
            UiDialogs.warn(api, parent, "A scan is already running.", "Authorization-Check Engine");
        }
    }

    public void stopScan() {
        engine.stop();
    }

    public void shutdown() {
        try {
            if (mainPanel != null) {
                ScanConfig config = settingsPanel.tryReadConfig();
                if (config != null) {
                    settingsStore.save(config);
                }
                mainPanel.saveUiState();
            }
        } catch (Exception ignored) {
        }
        engine.shutdown();
        try {
            if (activeRun != null && activeRun.status() == RunStatus.RUNNING) {
                runStore.markInterrupted(activeRun);
            }
        } catch (Exception ignored) {
        }
        try {
            if (catalogueWindow != null) {
                catalogueWindow.dispose();
            }
            if (creditsWindow != null) {
                creditsWindow.dispose();
            }
        } catch (Exception ignored) {
        }
    }

    private final class UiScanListener implements ScanListener {
        private final ScanRun run;

        private UiScanListener(ScanRun run) {
            this.run = run;
        }

        @Override
        public void onRow(int rowNumber, String variantRequest, String baselineResponse,
                          String variantResponse, String finding, String classificationSummary,
                          String message) {
            if (!finding.isEmpty()) {
                api.logging().logToOutput(message);
            }
            SwingUtilities.invokeLater(() -> {
                if (mainPanel != null) {
                    mainPanel.onRunRow(run, rowNumber, variantRequest, baselineResponse,
                            variantResponse, finding, classificationSummary);
                }
            });
        }

        @Override
        public void onProgress(int sentRequests, int totalRequests) {
            SwingUtilities.invokeLater(() -> {
                if (mainPanel != null) {
                    mainPanel.updateProgress(sentRequests, totalRequests);
                }
            });
        }

        @Override
        public void onLog(String message) {
            api.logging().logToOutput(message);
        }

        @Override
        public void onFinished(String summary, boolean stopped, boolean failed) {
            RunStatus status = failed ? RunStatus.FAILED
                    : stopped ? RunStatus.STOPPED : RunStatus.COMPLETED;
            runStore.finishRun(run, status, summary);
            api.logging().logToOutput(summary);
            SwingUtilities.invokeLater(() -> {
                if (mainPanel != null) {
                    mainPanel.onRunFinished(run, summary);
                }
            });
        }

        @Override
        public void onError(String message) {
            api.logging().logToError(message);
        }
    }
}
