package io.github.j0ey17.bypass.ui;

import burp.api.montoya.MontoyaApi;
import io.github.j0ey17.bypass.core.ExtensionController;
import io.github.j0ey17.bypass.core.SettingsStore;
import io.github.j0ey17.bypass.model.RequestTemplate;
import io.github.j0ey17.bypass.run.ScanRun;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JToolBar;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.util.List;

/**
 * Main Suite tab: slim primary toolbar, Runs dashboard + Queue tabs, compact status bar.
 */
public final class MainPanel extends JPanel {

    private static final String RUNS_DIVIDER_KEY = "ui.runs.splitDivider";

    private final MontoyaApi api;
    private final ExtensionController controller;
    private final SettingsStore settingsStore;

    private final MessageViewerPanel viewer;
    private final FindingsPanel findingsPanel;
    private final RunsPanel runsPanel;
    private final QueuePanel queuePanel;
    private final StatusBar statusBar = new StatusBar();
    private final JTabbedPane tabs = new JTabbedPane();
    private final JSplitPane runsSplit;
    private final JButton startButton = new JButton("Run");
    private final JButton stopButton = new JButton("Stop");

    public MainPanel(MontoyaApi api, ExtensionController controller, SettingsStore settingsStore) {
        super(new BorderLayout());
        this.api = api;
        this.controller = controller;
        this.settingsStore = settingsStore;

        this.viewer = new MessageViewerPanel(api);
        this.findingsPanel = new FindingsPanel(
                viewer,
                controller::resultForRow,
                controller::getRetained,
                controller::baselineRowFor,
                () -> {
                });
        this.runsPanel = new RunsPanel(
                this::renameSelectedRun,
                this::deleteSelectedRun,
                this::clearAllRuns,
                controller::selectRun);
        this.queuePanel = new QueuePanel(this::removeSelectedQueue, this::clearQueue,
                controller::setQueueDedupeEnabled);

        runsSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, runsPanel, findingsPanel);
        runsSplit.setResizeWeight(0.22);
        runsSplit.setOneTouchExpandable(true);
        runsSplit.setContinuousLayout(true);

        tabs.addTab("Runs", runsSplit);
        tabs.addTab("Queue", queuePanel);

        add(buildToolbar(), BorderLayout.NORTH);
        add(tabs, BorderLayout.CENTER);
        add(statusBar, BorderLayout.SOUTH);

        runsPanel.setRuns(controller.runsSnapshot(), controller.selectedRunId());
        findingsPanel.loadRun(controller.selectedRun());
        updateRunsTabTitle();
        updateQueueTabTitle();
        SwingUtilities.invokeLater(() -> {
            findingsPanel.setViewerDivider(settingsStore.loadInt(
                    SettingsStore.findingsVerticalDividerKey(), 0));
            int runsDivider = settingsStore.loadInt(RUNS_DIVIDER_KEY, 0);
            if (runsSplit.getHeight() > 0) {
                int target = runsDivider > 0 ? runsDivider
                        : Math.max(90, (int) Math.round(runsSplit.getHeight() * 0.22));
                runsSplit.setDividerLocation(target);
            }
        });
        try {
            api.userInterface().applyThemeToComponent(this);
        } catch (Exception ignored) {
        }
    }

    private JToolBar buildToolbar() {
        JToolBar toolbar = new JToolBar();
        toolbar.setFloatable(false);
        toolbar.setRollover(true);

        startButton.addActionListener(e -> controller.runScan(this));
        stopButton.addActionListener(e -> {
            controller.stopScan();
            statusBar.setState("Stopping after current request...");
        });
        stopButton.setEnabled(false);
        JButton estimateButton = new JButton("Estimate");
        estimateButton.addActionListener(e -> controller.showEstimate(this));
        JButton catalogueButton = new JButton("Ruleset / Catalogue");
        catalogueButton.addActionListener(e -> controller.openCatalogue());
        JButton creditsButton = new JButton("Credits");
        creditsButton.addActionListener(e -> controller.openCredits());
        JButton settingsButton = new JButton("Settings…");
        settingsButton.addActionListener(e -> controller.openSettings());

        // Left side: run controls + Settings. Right side: Ruleset / Catalogue + Credits.
        toolbar.add(startButton);
        toolbar.add(stopButton);
        toolbar.add(estimateButton);
        toolbar.add(settingsButton);
        toolbar.add(Box.createHorizontalGlue());
        toolbar.add(catalogueButton);
        toolbar.add(creditsButton);
        return toolbar;
    }

    public void onRunStarted(ScanRun run) {
        runsPanel.setRuns(controller.runsSnapshot(), run == null ? null : run.id());
        runsPanel.selectRun(run.id());
        findingsPanel.loadRun(run);
        tabs.setSelectedIndex(0);
        updateRunsTabTitle();
        statusBar.setState("Running " + run.plannedRequests() + " requests...");
    }

    public void onRunRow(ScanRun run, int rowNumber, String variantRequest, String baselineResponse,
                         String variantResponse, String finding, String classificationSummary) {
        runsPanel.updateRun(run);
        Long selected = controller.selectedRunId();
        if (selected != null && run != null && selected == run.id()) {
            findingsPanel.addRow(rowNumber, variantRequest, baselineResponse,
                    variantResponse, finding, classificationSummary);
        }
    }

    public void onRunFinished(ScanRun run, String summary) {
        setRunningState(false, 0);
        runsPanel.updateRun(run);
        runsPanel.setRuns(controller.runsSnapshot(), controller.selectedRunId());
        if (run != null && controller.selectedRunId() != null
                && controller.selectedRunId() == run.id()) {
            findingsPanel.loadRun(run);
        }
        int findings = run == null ? 0
                : run.findingsCount() + run.interestingCount() + run.exposureCount();
        statusBar.setState("Done · " + findings + " finding" + (findings == 1 ? "" : "s"), summary);
        updateRunsTabTitle();
    }

    public void showSelectedRun(ScanRun run) {
        if (run != null) {
            runsPanel.selectRun(run.id());
        }
        findingsPanel.loadRun(run);
        if (run == null) {
            statusBar.setState("Ready");
        } else {
            String tooltip = run.configSummary().isEmpty() ? null : run.configSummary();
            String summary = run.lastSummary().isEmpty() ? run.status().label()
                    : run.status().label() + " · " + run.lastSummary();
            statusBar.setState(run.name() + " — " + summary, tooltip);
        }
    }

    public void onRunsChanged(List<ScanRun> runs, Long selectedId) {
        runsPanel.setRuns(runs, selectedId);
        updateRunsTabTitle();
    }

    private void renameSelectedRun() {
        Long id = runsPanel.selectedRunId();
        if (id == null) {
            return;
        }
        String current = "";
        for (ScanRun run : controller.runsSnapshot()) {
            if (run.id() == id) {
                current = run.name();
                break;
            }
        }
        String value = (String) JOptionPane.showInputDialog(this, "Run name:", "Rename Run",
                JOptionPane.PLAIN_MESSAGE, null, null, current);
        if (value != null && !value.trim().isEmpty()) {
            controller.renameRun(id, value);
        }
    }

    private void deleteSelectedRun() {
        Long id = runsPanel.selectedRunId();
        if (id == null) {
            return;
        }
        if (UiDialogs.confirm(api, this,
                "Delete selected run and its retained requests/responses? This cannot be undone.",
                "Delete Run")) {
            controller.deleteRun(id);
        }
    }

    private void clearAllRuns() {
        if (controller.runsSnapshot().isEmpty()) {
            return;
        }
        if (UiDialogs.confirm(api, this,
                "Delete ALL runs and their retained requests/responses? This cannot be undone.",
                "Clear All Runs")) {
            controller.clearAllRuns();
        }
    }

    private void removeSelectedQueue() {
        controller.removeQueueRows(queuePanel.selectedModelRows());
        queuePanel.clearSelection();
    }

    private void clearQueue() {
        controller.clearQueue();
    }

    public void updateProgress(int sent, int total) {
        statusBar.setProgress(sent, total);
        if (total > 0) {
            statusBar.setState("Running " + Math.min(sent, total) + " / " + total);
        }
    }

    public void setRunningState(boolean running, int total) {
        startButton.setEnabled(!running);
        stopButton.setEnabled(running);
        runsPanel.setActionsEnabled(!running);
        queuePanel.setActionsEnabled(!running);
        controller.setSettingsInputsEnabled(!running);
        if (running) {
            statusBar.setProgress(0, total);
            statusBar.setState("Running " + total + " requests...");
        }
    }

    public void setStatus(String message) {
        statusBar.setState(message);
    }

    public void refreshQueue(List<RequestTemplate> templates) {
        queuePanel.setTemplates(templates);
        queuePanel.setActionsEnabled(!controller.isRunning());
        updateQueueTabTitle();
    }

    private void updateRunsTabTitle() {
        int index = tabs.indexOfComponent(runsSplit);
        if (index >= 0) {
            int count = runsPanel.getTable().getRowCount();
            tabs.setTitleAt(index, count > 0 ? "Runs (" + count + ")" : "Runs");
        }
    }

    private void updateQueueTabTitle() {
        int index = tabs.indexOfComponent(queuePanel);
        if (index >= 0) {
            int count = queuePanel.getTable().getRowCount();
            tabs.setTitleAt(index, count > 0 ? "Queue (" + count + ")" : "Queue");
        }
    }

    public void saveUiState() {
        try {
            settingsStore.saveInt(SettingsStore.findingsVerticalDividerKey(), findingsPanel.viewerDivider());
            settingsStore.saveInt(RUNS_DIVIDER_KEY, runsSplit.getDividerLocation());
        } catch (Exception ignored) {
        }
    }
}
