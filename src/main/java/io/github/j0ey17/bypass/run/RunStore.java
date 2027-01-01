package io.github.j0ey17.bypass.run;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import io.github.j0ey17.bypass.model.ResultRecord;
import io.github.j0ey17.bypass.model.RetainedMessage;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Owns run history and project-scoped persistence through Montoya extensionData(). */
public final class RunStore {

    private static final Pattern RUN_NAME_KEY = Pattern.compile("^run\\.(\\d+)\\.name$");

    private final MontoyaApi api;
    private final List<ScanRun> runs = new ArrayList<>();
    private ScanRun selected;
    private long nextId = 1;

    public RunStore(MontoyaApi api) {
        this.api = api;
        loadFromPersistence();
        if (!runs.isEmpty()) {
            selected = runs.get(0);
        }
    }

    public synchronized List<ScanRun> runsSnapshot() {
        return List.copyOf(runs);
    }

    public synchronized ScanRun selectedRun() {
        return selected;
    }

    public synchronized Long selectedRunId() {
        return selected == null ? null : selected.id();
    }

    public synchronized ScanRun createRun(String name, String configSummary, String configJson,
                                          int plannedRequests) {
        long id = nextId++;
        String startedAt = Instant.now().truncatedTo(ChronoUnit.MILLIS).toString();
        String effectiveName = name == null || name.trim().isEmpty() ? "Run #" + id : name.trim();
        ScanRun run = new ScanRun(id, effectiveName, startedAt);
        run.setConfig(configSummary, configJson);
        run.setPlannedRequests(plannedRequests);
        runs.add(0, run);
        selected = run;
        return run;
    }

    public synchronized void finishRun(ScanRun run, RunStatus status, String summary) {
        if (run == null) {
            return;
        }
        run.setLastSummary(summary);
        run.finish(status, Instant.now().truncatedTo(ChronoUnit.MILLIS).toString());
        try {
            saveRun(run);
        } catch (Exception e) {
            logError("Failed to persist run #" + run.id(), e);
        }
    }

    public synchronized void markInterrupted(ScanRun run) {
        if (run == null || run.status() != RunStatus.RUNNING) {
            return;
        }
        run.finish(RunStatus.INTERRUPTED, Instant.now().truncatedTo(ChronoUnit.MILLIS).toString());
        try {
            ensureMessages(run);
            saveRun(run);
        } catch (Exception e) {
            logError("Failed to persist interrupted run #" + run.id(), e);
        }
    }

    public synchronized void selectRun(long id) {
        for (ScanRun run : runs) {
            if (run.id() == id) {
                if (selected != null && selected != run && selected.status() != RunStatus.RUNNING) {
                    selected.unloadMessages();
                }
                try {
                    ensureMessages(run);
                } catch (Exception e) {
                    logError("Failed to load messages for run #" + run.id(), e);
                }
                selected = run;
                return;
            }
        }
    }

    public synchronized void renameRun(long id, String name) {
        for (ScanRun run : runs) {
            if (run.id() == id) {
                run.setName(name);
                try {
                    ensureMessages(run);
                    saveRun(run);
                } catch (Exception e) {
                    logError("Failed to persist renamed run #" + id, e);
                }
                return;
            }
        }
    }

    public synchronized void deleteRun(long id) {
        ScanRun found = null;
        for (ScanRun run : runs) {
            if (run.id() == id) {
                found = run;
                break;
            }
        }
        if (found == null) {
            return;
        }
        runs.remove(found);
        deleteKeysWithPrefix("run." + id + ".");
        if (selected == found) {
            selected = runs.isEmpty() ? null : runs.get(0);
            if (selected != null) {
                try {
                    ensureMessages(selected);
                } catch (Exception e) {
                    logError("Failed to load messages for run #" + selected.id(), e);
                }
            }
        }
    }

    public synchronized void clearAll() {
        Set<String> prefixes = new TreeSet<>();
        for (ScanRun run : runs) {
            prefixes.add("run." + run.id() + ".");
        }
        for (String prefix : prefixes) {
            deleteKeysWithPrefix(prefix);
        }
        runs.clear();
        selected = null;
    }

    public synchronized void saveRun(ScanRun run) {
        if (api == null || run == null) {
            return;
        }
        PersistedObject data = api.persistence().extensionData();
        String p = "run." + run.id() + ".";
        data.setString(p + "name", run.name());
        data.setString(p + "startedAt", run.startedAt());
        data.setString(p + "finishedAt", run.finishedAt());
        data.setString(p + "status", run.status().name());
        data.setString(p + "configSummary", run.configSummary());
        data.setString(p + "configJson", run.configJson());
        data.setString(p + "lastSummary", run.lastSummary());
        data.setInteger(p + "plannedRequests", run.plannedRequests());
        data.setInteger(p + "sentRequests", run.sentRequests());
        data.setInteger(p + "skippedTemplates", run.skippedTemplates());
        data.setInteger(p + "skippedScope", run.skippedScope());
        data.setLong(p + "durationMs", run.durationMs());

        List<ResultRecord> results = run.resultsSnapshot();
        Map<Integer, Integer> baselines = run.baselinesSnapshot();
        Map<Integer, RetainedMessage> messages = run.messagesSnapshot();
        PersistedList<String> rows = PersistedList.persistedStringList();
        PersistedList<ByteArray> requests = PersistedList.persistedByteArrayList();
        PersistedList<ByteArray> responses = PersistedList.persistedByteArrayList();
        for (int i = 0; i < results.size(); i++) {
            int rowNumber = i + 1;
            int baselineRow = baselines.getOrDefault(rowNumber, rowNumber);
            rows.add(RunJson.encodeRow(results.get(i), baselineRow));
            RetainedMessage message = messages.get(rowNumber);
            byte[] reqBytes = message == null ? new byte[0] : message.requestBytes();
            byte[] respBytes = message == null ? new byte[0] : message.responseBytes();
            requests.add(ByteArray.byteArray(reqBytes == null ? new byte[0] : reqBytes));
            responses.add(ByteArray.byteArray(respBytes == null ? new byte[0] : respBytes));
        }
        data.setStringList(p + "rows", rows);
        data.setByteArrayList(p + "requests", requests);
        data.setByteArrayList(p + "responses", responses);
    }

    public synchronized void ensureMessages(ScanRun run) {
        if (run == null || run.messagesLoaded()) {
            return;
        }
        try {
            PersistedObject data = api.persistence().extensionData();
            String p = "run." + run.id() + ".";
            PersistedList<ByteArray> requests = data.getByteArrayList(p + "requests");
            PersistedList<ByteArray> responses = data.getByteArrayList(p + "responses");
            int count = run.rowCount();
            Map<Integer, RetainedMessage> loaded = new HashMap<>();
            for (int i = 0; i < count; i++) {
                byte[] req = new byte[0];
                byte[] resp = new byte[0];
                if (requests != null && i < requests.size() && requests.get(i) != null) {
                    req = requests.get(i).getBytes();
                }
                if (responses != null && i < responses.size() && responses.get(i) != null) {
                    resp = responses.get(i).getBytes();
                }
                loaded.put(i + 1, new RetainedMessage(null, req, resp, false, false));
            }
            run.setLoadedMessages(loaded);
        } catch (Exception e) {
            logError("Failed to load persisted messages for run #" + run.id(), e);
            run.setLoadedMessages(new HashMap<>());
        }
    }

    private void loadFromPersistence() {
        if (api == null) {
            return;
        }
        try {
            PersistedObject data = api.persistence().extensionData();
            Set<Long> ids = new TreeSet<>();
            for (String key : data.stringKeys()) {
                Matcher m = RUN_NAME_KEY.matcher(key);
                if (m.matches()) {
                    ids.add(Long.parseLong(m.group(1)));
                }
            }
            for (long id : ids) {
                String p = "run." + id + ".";
                String name = getStr(data, p + "name", "Run #" + id);
                String startedAt = getStr(data, p + "startedAt", "");
                String finishedAt = getStr(data, p + "finishedAt", "");
                RunStatus status = RunStatus.fromName(getStr(data, p + "status", RunStatus.INTERRUPTED.name()));
                if (status == RunStatus.RUNNING) {
                    status = RunStatus.INTERRUPTED;
                    if (finishedAt.isEmpty()) {
                        finishedAt = Instant.now().truncatedTo(ChronoUnit.MILLIS).toString();
                    }
                }
                ScanRun run = new ScanRun(id, name, startedAt);
                run.setConfig(getStr(data, p + "configSummary", ""), getStr(data, p + "configJson", ""));
                run.setLastSummary(getStr(data, p + "lastSummary", ""));
                run.setPlannedRequests(getInt(data, p + "plannedRequests", 0));
                run.setRunStats(getInt(data, p + "sentRequests", 0),
                        getInt(data, p + "skippedTemplates", 0),
                        getInt(data, p + "skippedScope", 0),
                        getLong(data, p + "durationMs", 0L));
                run.finish(status, finishedAt);

                PersistedList<String> rowsList = data.getStringList(p + "rows");
                List<ResultRecord> records = new ArrayList<>();
                Map<Integer, Integer> baselines = new HashMap<>();
                if (rowsList != null) {
                    for (String rowJson : rowsList) {
                        try {
                            RunJson.RowData row = RunJson.decodeRow(rowJson);
                            records.add(row.record());
                            baselines.put(records.size(), row.baselineRow() > 0
                                    ? row.baselineRow() : records.size());
                        } catch (Exception e) {
                            logError("Failed to decode persisted row for run #" + id, e);
                        }
                    }
                }
                run.restoreRows(records, baselines);
                runs.add(run);
                if (id >= nextId) {
                    nextId = id + 1;
                }
            }
            runs.sort(Comparator.comparingLong(ScanRun::id).reversed());
        } catch (Exception e) {
            logError("Failed to load persisted runs", e);
        }
    }

    private void deleteKeysWithPrefix(String prefix) {
        try {
            PersistedObject data = api.persistence().extensionData();
            for (String key : new ArrayList<>(data.stringKeys())) {
                if (key.startsWith(prefix)) {
                    data.deleteString(key);
                }
            }
            for (String key : new ArrayList<>(data.integerKeys())) {
                if (key.startsWith(prefix)) {
                    data.deleteInteger(key);
                }
            }
            for (String key : new ArrayList<>(data.longKeys())) {
                if (key.startsWith(prefix)) {
                    data.deleteLong(key);
                }
            }
            for (String key : new ArrayList<>(data.stringListKeys())) {
                if (key.startsWith(prefix)) {
                    data.deleteStringList(key);
                }
            }
            for (String key : new ArrayList<>(data.byteArrayListKeys())) {
                if (key.startsWith(prefix)) {
                    data.deleteByteArrayList(key);
                }
            }
        } catch (Exception e) {
            logError("Failed to delete persisted run data", e);
        }
    }

    private static String getStr(PersistedObject data, String key, String fallback) {
        try {
            String v = data.getString(key);
            return v == null ? fallback : v;
        } catch (Exception e) {
            return fallback;
        }
    }

    private static int getInt(PersistedObject data, String key, int fallback) {
        try {
            Integer v = data.getInteger(key);
            return v == null ? fallback : v;
        } catch (Exception e) {
            return fallback;
        }
    }

    private static long getLong(PersistedObject data, String key, long fallback) {
        try {
            Long v = data.getLong(key);
            return v == null ? fallback : v;
        } catch (Exception e) {
            return fallback;
        }
    }

    private void logError(String message, Throwable t) {
        try {
            if (api != null) {
                api.logging().logToError(message, t);
            }
        } catch (Exception ignored) {
        }
    }
}
