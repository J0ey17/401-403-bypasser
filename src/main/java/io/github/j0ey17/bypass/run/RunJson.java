package io.github.j0ey17.bypass.run;

import io.github.j0ey17.bypass.core.ScanConfig;
import io.github.j0ey17.bypass.model.ResultRecord;
import io.github.j0ey17.bypass.rules.JsonParser;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** JSON serialization for run result rows and config snapshots. */
public final class RunJson {

    private RunJson() {
    }

    public record RowData(ResultRecord record, int baselineRow) {
    }

    public static String encodeRow(ResultRecord r, int baselineRow) {
        StringBuilder sb = new StringBuilder();
        sb.append('{');
        field(sb, "startedDateTime", r.startedDateTime());
        sb.append(',');
        num(sb, "timeMs", r.timeMs());
        sb.append(',');
        field(sb, "url", r.url());
        sb.append(',');
        field(sb, "method", r.method());
        sb.append(',');
        if (r.status() == null) {
            sb.append("\"status\":null,");
        } else {
            sb.append("\"status\":").append(r.status()).append(',');
        }
        field(sb, "statusText", r.statusText());
        sb.append(',');
        field(sb, "location", r.location());
        sb.append(',');
        field(sb, "finding", r.finding());
        sb.append(',');
        field(sb, "reasonCode", r.reasonCode());
        sb.append(',');
        field(sb, "reason", r.reason());
        sb.append(',');
        field(sb, "evidence", r.evidence());
        sb.append(',');
        field(sb, "summary", r.summary());
        sb.append(',');
        field(sb, "group", r.group());
        sb.append(',');
        field(sb, "rule", r.rule());
        sb.append(',');
        field(sb, "requestMime", r.requestMime());
        sb.append(',');
        num(sb, "requestBodyLen", r.requestBodyLen());
        sb.append(',');
        field(sb, "responseMime", r.responseMime());
        sb.append(',');
        num(sb, "responseBodyLen", r.responseBodyLen());
        sb.append(',');
        sb.append("\"retained\":").append(r.retained()).append(',');
        field(sb, "bodyHash", r.bodyHash());
        sb.append(',');
        num(sb, "baselineRow", baselineRow);
        sb.append(',');
        headers(sb, "requestHeaders", r.requestHeaders());
        sb.append(',');
        queryParams(sb, r.queryParams());
        sb.append(',');
        headers(sb, "responseHeaders", r.responseHeaders());
        sb.append('}');
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    public static RowData decodeRow(String json) {
        Map<String, Object> m = (Map<String, Object>) JsonParser.parse(json);
        ResultRecord record = new ResultRecord(
                str(m.get("startedDateTime")),
                lng(m.get("timeMs")),
                str(m.get("url")),
                str(m.get("method")),
                m.get("status") == null ? null : (int) lng(m.get("status")),
                str(m.get("statusText")),
                str(m.get("location")),
                str(m.get("finding")),
                str(m.get("reasonCode")),
                str(m.get("reason")),
                str(m.get("evidence")),
                str(m.get("summary")),
                str(m.get("group")),
                str(m.get("rule")),
                decodeHeaders(m.get("requestHeaders")),
                str(m.get("requestMime")),
                decodeQuery(m.get("queryParams")),
                (int) lng(m.get("requestBodyLen")),
                decodeHeaders(m.get("responseHeaders")),
                str(m.get("responseMime")),
                (int) lng(m.get("responseBodyLen")),
                Boolean.TRUE.equals(m.get("retained")),
                str(m.get("bodyHash")));
        int baselineRow = m.get("baselineRow") == null ? 0 : (int) lng(m.get("baselineRow"));
        return new RowData(record, baselineRow);
    }

    public static String encodeConfig(ScanConfig c) {
        if (c == null) {
            return "{}";
        }
        StringBuilder sb = new StringBuilder("{");
        field(sb, "scanLevel", c.scanLevel().id());
        sb.append(',');
        boolField(sb, "safeMethods", c.safeMethods());
        sb.append(',');
        boolField(sb, "scopeOnly", c.scopeOnly());
        sb.append(',');
        field(sb, "combinationMode", c.combinationMode().id());
        sb.append(',');
        sb.append("\"rate\":").append(c.rate()).append(',');
        num(sb, "delayMs", c.delayMs());
        sb.append(',');
        num(sb, "maxRequests", c.maxRequests());
        sb.append(',');
        sb.append("\"enabledSegmentTransforms\":[");
        int i = 0;
        for (String id : c.enabledSegmentTransforms()) {
            if (i++ > 0) {
                sb.append(',');
            }
            quote(sb, id);
        }
        sb.append("]}");
        return sb.toString();
    }

    private static void boolField(StringBuilder sb, String name, boolean value) {
        quote(sb, name);
        sb.append(':').append(value);
    }

    private static void num(StringBuilder sb, String name, long value) {
        quote(sb, name);
        sb.append(':').append(value);
    }

    private static void field(StringBuilder sb, String name, String value) {
        quote(sb, name);
        sb.append(':');
        quote(sb, value == null ? "" : value);
    }

    private static void headers(StringBuilder sb, String name, List<ResultRecord.Header> list) {
        quote(sb, name);
        sb.append(":[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            ResultRecord.Header h = list.get(i);
            sb.append('{');
            field(sb, "name", h.name());
            sb.append(',');
            field(sb, "value", h.value());
            sb.append('}');
        }
        sb.append(']');
    }

    private static void queryParams(StringBuilder sb, List<ResultRecord.QueryParam> list) {
        quote(sb, "queryParams");
        sb.append(":[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            ResultRecord.QueryParam p = list.get(i);
            sb.append('{');
            field(sb, "name", p.name());
            sb.append(',');
            field(sb, "value", p.value());
            sb.append('}');
        }
        sb.append(']');
    }

    @SuppressWarnings("unchecked")
    private static List<ResultRecord.Header> decodeHeaders(Object value) {
        List<ResultRecord.Header> out = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                Map<String, Object> m = (Map<String, Object>) item;
                out.add(new ResultRecord.Header(str(m.get("name")), str(m.get("value"))));
            }
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<ResultRecord.QueryParam> decodeQuery(Object value) {
        List<ResultRecord.QueryParam> out = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                Map<String, Object> m = (Map<String, Object>) item;
                out.add(new ResultRecord.QueryParam(str(m.get("name")), str(m.get("value"))));
            }
        }
        return out;
    }

    private static String str(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static long lng(Object value) {
        if (value instanceof Number n) {
            return n.longValue();
        }
        return 0L;
    }

    private static void quote(StringBuilder sb, String value) {
        sb.append('"');
        if (value != null) {
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\b' -> sb.append("\\b");
                    case '\f' -> sb.append("\\f");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    default -> {
                        if (c < 0x20) {
                            sb.append(String.format("\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                    }
                }
            }
        }
        sb.append('"');
    }
}
