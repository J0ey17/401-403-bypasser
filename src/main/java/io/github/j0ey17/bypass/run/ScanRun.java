package io.github.j0ey17.bypass.run;

import io.github.j0ey17.bypass.core.Classifier;
import io.github.j0ey17.bypass.model.ResultRecord;
import io.github.j0ey17.bypass.model.RetainedMessage;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** One dashboard run: metadata, all result rows, baseline links and retained full messages. */
public final class ScanRun {

    private final long id;
    private volatile String name;
    private final String startedAt;
    private volatile String finishedAt = "";
    private volatile RunStatus status = RunStatus.RUNNING;
    private volatile String configSummary = "";
    private volatile String configJson = "";
    private volatile String lastSummary = "";
    private volatile int plannedRequests;
    private volatile int sentRequests;
    private volatile int skippedTemplates;
    private volatile int skippedScope;
    private volatile long durationMs;
    private volatile int findingsCount;
    private volatile int interestingCount;
    private volatile int exposureCount;
    private volatile int errorsCount;

    private final List<ResultRecord> results = new ArrayList<>();
    private final Map<Integer, RetainedMessage> messages = new HashMap<>();
    private final Map<Integer, Integer> baselineByRow = new HashMap<>();
    private volatile boolean messagesLoaded = true;

    public ScanRun(long id, String name, String startedAt) {
        this.id = id;
        this.name = name == null || name.isEmpty() ? "Run #" + id : name;
        this.startedAt = startedAt == null ? "" : startedAt;
    }

    public long id() {
        return id;
    }

    public String name() {
        return name;
    }

    public void setName(String name) {
        if (name != null && !name.trim().isEmpty()) {
            this.name = name.trim();
        }
    }

    public String startedAt() {
        return startedAt;
    }

    public String finishedAt() {
        return finishedAt;
    }

    public RunStatus status() {
        return status;
    }

    public String configSummary() {
        return configSummary;
    }

    public void setConfig(String configSummary, String configJson) {
        this.configSummary = configSummary == null ? "" : configSummary;
        this.configJson = configJson == null ? "" : configJson;
    }

    public String configJson() {
        return configJson;
    }

    public String lastSummary() {
        return lastSummary;
    }

    public void setLastSummary(String lastSummary) {
        this.lastSummary = lastSummary == null ? "" : lastSummary;
    }

    public int plannedRequests() {
        return plannedRequests;
    }

    public void setPlannedRequests(int plannedRequests) {
        this.plannedRequests = plannedRequests;
    }

    public int sentRequests() {
        return sentRequests;
    }

    public void setRunStats(int sentRequests, int skippedTemplates, int skippedScope, long durationMs) {
        this.sentRequests = sentRequests;
        this.skippedTemplates = skippedTemplates;
        this.skippedScope = skippedScope;
        this.durationMs = durationMs;
    }

    public int skippedTemplates() {
        return skippedTemplates;
    }

    public int skippedScope() {
        return skippedScope;
    }

    public long durationMs() {
        return durationMs;
    }

    public int findingsCount() {
        return findingsCount;
    }

    public int interestingCount() {
        return interestingCount;
    }

    public int exposureCount() {
        return exposureCount;
    }

    public int errorsCount() {
        return errorsCount;
    }

    public int rowCount() {
        synchronized (results) {
            return results.size();
        }
    }

    public ScanRun finish(RunStatus finalStatus, String finishedAt) {
        this.status = finalStatus;
        this.finishedAt = finishedAt == null ? "" : finishedAt;
        return this;
    }

    public int addRow(ResultRecord record, RetainedMessage message, int baselineRow) {
        int rowNumber;
        synchronized (results) {
            rowNumber = results.size() + 1;
            results.add(record);
            String group = record.group();
            boolean groupIsBaseline = "baseline".equals(group) || "framework-baseline".equals(group);
            baselineByRow.put(rowNumber, groupIsBaseline || baselineRow <= 0 ? rowNumber : baselineRow);
            if (message != null) {
                messages.put(rowNumber, message);
            }
            String finding = record.finding();
            if (Classifier.POSSIBLE_BYPASS.equals(finding)) {
                findingsCount++;
            } else if (Classifier.INTERESTING.equals(finding)) {
                interestingCount++;
            } else if (Classifier.EXPOSURE.equals(finding)) {
                exposureCount++;
            }
            Integer status = record.status();
            if (status == null || status == 0 || status == 500 || status == 502
                    || status == 503 || status == 504) {
                errorsCount++;
            }
        }
        return rowNumber;
    }

    /** Restore a persisted run's row metadata without loading message bytes yet. */
    public void restoreRows(List<ResultRecord> restoredResults, Map<Integer, Integer> restoredBaselines) {
        synchronized (results) {
            results.clear();
            baselineByRow.clear();
            results.addAll(restoredResults);
            baselineByRow.putAll(restoredBaselines);
            findingsCount = 0;
            interestingCount = 0;
            exposureCount = 0;
            errorsCount = 0;
            for (ResultRecord record : results) {
                String finding = record.finding();
                if (Classifier.POSSIBLE_BYPASS.equals(finding)) {
                    findingsCount++;
                } else if (Classifier.INTERESTING.equals(finding)) {
                    interestingCount++;
                } else if (Classifier.EXPOSURE.equals(finding)) {
                    exposureCount++;
                }
                Integer status = record.status();
                if (status == null || status == 0 || status == 500 || status == 502
                        || status == 503 || status == 504) {
                    errorsCount++;
                }
            }
            messages.clear();
            messagesLoaded = false;
        }
    }

    public void setLoadedMessages(Map<Integer, RetainedMessage> loaded) {
        synchronized (results) {
            messages.clear();
            if (loaded != null) {
                messages.putAll(loaded);
            }
            messagesLoaded = true;
        }
    }

    public boolean messagesLoaded() {
        return messagesLoaded;
    }

    public void unloadMessages() {
        synchronized (results) {
            messages.clear();
            messagesLoaded = false;
        }
    }

    public ResultRecord resultForRow(int rowNumber) {
        synchronized (results) {
            if (rowNumber <= 0 || rowNumber > results.size()) {
                return null;
            }
            return results.get(rowNumber - 1);
        }
    }

    public RetainedMessage retainedForRow(int rowNumber) {
        synchronized (results) {
            return messages.get(rowNumber);
        }
    }

    public Integer baselineRowFor(int rowNumber) {
        synchronized (results) {
            return baselineByRow.get(rowNumber);
        }
    }

    public List<ResultRecord> resultsSnapshot() {
        synchronized (results) {
            return List.copyOf(results);
        }
    }

    public Map<Integer, RetainedMessage> messagesSnapshot() {
        synchronized (results) {
            return new HashMap<>(messages);
        }
    }

    public Map<Integer, Integer> baselinesSnapshot() {
        synchronized (results) {
            return new HashMap<>(baselineByRow);
        }
    }
}
