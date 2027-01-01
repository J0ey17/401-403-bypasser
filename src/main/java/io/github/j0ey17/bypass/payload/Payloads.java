package io.github.j0ey17.bypass.payload;

import io.github.j0ey17.bypass.model.Attempt;
import io.github.j0ey17.bypass.model.RequestTemplate;
import io.github.j0ey17.bypass.model.TargetInfo;
import io.github.j0ey17.bypass.rules.RuleCatalog;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Generic executor for declarative catalogue rules. No payload lists are
 * hardcoded here; the catalog is the single source of truth.
 */
public final class Payloads {

    private Payloads() {
    }

    public static long countRule(RuleCatalog.Rule rule, RequestTemplate template, boolean safeMethods) {
        TargetInfo target = UrlUtils.targetFromTemplate(template);
        UrlUtils.PathContext ctx = UrlUtils.splitPathCtx(target.path());
        int segments = nonEmptySegments(ctx);
        String op = rule.opType();
        return switch (op) {
            case "path_template" -> 1;
            case "boundary_insert" -> (long) Math.max(0, segments - 1) * rule.listParam("values").size();
            case "path_suffix", "slash_multiplier", "prefix_static", "after_query_suffix", "url_query_append",
                 "url_raw_suffix", "header_values" -> rule.listParam("values").size();
            case "suffix_case" -> (long) Math.max(0, segments - 1) * 2;
            case "trailing_toggle" -> 1;
            case "header_set", "header_bundle", "header_remove" -> 1;
            case "header_list" -> rule.listParam("headers").size();
            case "verb_list" -> verbCount(template.method(), rule, safeMethods);
            case "method_case" -> methodCaseList(template.method(), rule.listParam("values")).size();
            case "probe_list" -> 0;
            default -> 0;
        };
    }

    public static List<Attempt> buildRuleAttempts(RuleCatalog.Rule rule, RequestTemplate template, boolean safeMethods) {
        TargetInfo target = UrlUtils.targetFromTemplate(template);
        UrlUtils.PathContext ctx = UrlUtils.splitPathCtx(target.path());
        String group = rule.category();
        List<Attempt> out = new ArrayList<>();
        String op = rule.opType();
        switch (op) {
            case "path_template" -> {
                String path = expandPathTemplate(rule.param("template"), target, ctx);
                String method = rule.param("method").isEmpty() ? target.method() : rule.param("method");
                out.add(Attempt.simple(group, rule.id(), rule.title(), UrlUtils.urlWithPath(target, path), method));
            }
            case "boundary_insert" -> {
                List<String> values = rule.listParam("values");
                List<String> parts = ctx.parts();
                List<Integer> indexes = nonEmptyIndexes(parts);
                for (int n = 1; n < indexes.size(); n++) {
                    int index = indexes.get(n);
                    String prefix = String.join("/", parts.subList(0, index));
                    String suffix = String.join("/", parts.subList(index, parts.size()));
                    for (String marker : values) {
                        String path = prefix + marker + suffix;
                        out.add(Attempt.simple(group, rule.id() + ":" + n + ":" + marker,
                                rule.title() + " " + marker, UrlUtils.urlWithPath(target, path), target.method()));
                    }
                }
            }
            case "path_suffix" -> {
                for (String value : rule.listParam("values")) {
                    String path = ctx.clean() + value;
                    out.add(Attempt.simple(group, rule.id() + ":" + value,
                            rule.title() + " " + value, UrlUtils.urlWithPath(target, path), target.method()));
                }
            }
            case "slash_multiplier" -> {
                for (String value : rule.listParam("values")) {
                    String path = ctx.clean().replace("/", value);
                    out.add(Attempt.simple(group, rule.id() + ":" + value,
                            rule.title() + " " + value, UrlUtils.urlWithPath(target, path), target.method()));
                }
            }
            case "suffix_case" -> {
                List<String> parts = ctx.parts();
                List<Integer> indexes = nonEmptyIndexes(parts);
                for (int n = 1; n < indexes.size(); n++) {
                    int index = indexes.get(n);
                    String prefix = String.join("/", parts.subList(0, index));
                    String suffix = String.join("/", parts.subList(index, parts.size()));
                    String upper = prefix + "/" + suffix.toUpperCase(Locale.ROOT);
                    String lower = prefix + "/" + suffix.toLowerCase(Locale.ROOT);
                    out.add(Attempt.simple(group, rule.id() + ":upper:" + n,
                            "Uppercase from segment " + index, UrlUtils.urlWithPath(target, upper), target.method()));
                    out.add(Attempt.simple(group, rule.id() + ":lower:" + n,
                            "Lowercase from segment " + index, UrlUtils.urlWithPath(target, lower), target.method()));
                }
            }
            case "trailing_toggle" -> {
                String path = ctx.clean();
                if (path.endsWith("/")) {
                    path = path.length() > 1 ? path.substring(0, path.length() - 1) : "/";
                } else {
                    path = path + "/";
                }
                out.add(Attempt.simple(group, rule.id(), rule.title(), UrlUtils.urlWithPath(target, path), target.method()));
            }
            case "prefix_static" -> {
                for (String value : rule.listParam("values")) {
                    String path = value + ctx.clean();
                    out.add(Attempt.simple(group, rule.id() + ":" + value,
                            rule.title() + " " + value, UrlUtils.urlWithPath(target, path), target.method()));
                }
            }
            case "after_query_suffix" -> {
                for (String value : rule.listParam("values")) {
                    out.add(Attempt.simple(group, rule.id() + ":" + value, rule.title() + " " + value,
                            target.url() + value, target.method()));
                }
            }
            case "header_set", "header_bundle" -> {
                Map<String, String> headers = new LinkedHashMap<>();
                for (Map.Entry<String, String> e : rule.mapParam("headers").entrySet()) {
                    headers.put(e.getKey(), expandHeaderValue(e.getValue(), target, ctx));
                }
                String url = "root".equalsIgnoreCase(rule.param("urlMode"))
                        ? target.origin() + "/" : target.url();
                String method = rule.param("method").isEmpty() ? target.method() : rule.param("method");
                out.add(Attempt.withHeaders(group, rule.id(), rule.title(), url, method, headers));
            }
            case "header_remove" -> {
                Map<String, String> headers = new LinkedHashMap<>();
                for (Map.Entry<String, String> e : rule.mapParam("headers").entrySet()) {
                    headers.put(e.getKey(), expandHeaderValue(e.getValue(), target, ctx));
                }
                List<String> remove = rule.listParam("removeHeaders");
                out.add(new Attempt(group, rule.id(), rule.title(), target.url(), target.method(),
                        headers, remove, false, "", "", null));
            }
            case "header_list" -> {
                String value = expandHeaderValue(rule.param("value"), target, ctx);
                for (String header : rule.listParam("headers")) {
                    Map<String, String> headers = new LinkedHashMap<>();
                    headers.put(header, value);
                    out.add(Attempt.withHeaders(group, rule.id() + ":" + header,
                            rule.title() + " [" + header + "]", target.url(), target.method(), headers));
                }
            }
            case "header_values" -> {
                String header = rule.param("header");
                for (String value : rule.listParam("values")) {
                    Map<String, String> headers = new LinkedHashMap<>();
                    headers.put(header, value);
                    out.add(Attempt.withHeaders(group, rule.id() + ":" + value,
                            rule.title() + " [" + value + "]", target.url(), target.method(), headers));
                }
            }
            case "url_query_append" -> {
                String separator = target.url().contains("?") ? "&" : "?";
                for (String value : rule.listParam("values")) {
                    out.add(Attempt.simple(group, rule.id() + ":" + value, rule.title() + " " + value,
                            target.url() + separator + value, target.method()));
                }
            }
            case "url_raw_suffix" -> {
                for (String value : rule.listParam("values")) {
                    out.add(Attempt.simple(group, rule.id() + ":" + value, rule.title() + " " + value,
                            target.url() + value, target.method()));
                }
            }
            case "verb_list" -> {
                for (String verb : rule.listParam(safeMethods ? "safeValues" : "values")) {
                    if (verb.equals(target.method())) {
                        continue;
                    }
                    out.add(new Attempt(group, rule.id() + ":" + verb.toLowerCase(Locale.ROOT),
                            verb + " method", target.url(), verb, Map.of(), List.of(),
                            verb.equals("HEAD"), "", "", null));
                }
            }
            case "method_case" -> {
                for (String method : methodCaseList(target.method(), rule.listParam("values"))) {
                    out.add(Attempt.simple(group, rule.id() + ":" + method, method + " method",
                            target.url(), method));
                }
            }
            case "probe_list" -> {
                // origin-level probes are handled by ScanEngine/FrameworkProbes
            }
            default -> throw new IllegalArgumentException("Unsupported rule operation: " + op + " (" + rule.id() + ")");
        }
        return out;
    }

    private static int nonEmptySegments(UrlUtils.PathContext ctx) {
        int n = 0;
        for (String part : ctx.parts()) {
            if (!part.isEmpty()) {
                n++;
            }
        }
        return n;
    }

    private static List<Integer> nonEmptyIndexes(List<String> parts) {
        List<Integer> indexes = new ArrayList<>();
        for (int i = 0; i < parts.size(); i++) {
            if (!parts.get(i).isEmpty()) {
                indexes.add(i);
            }
        }
        return indexes;
    }

    private static int verbCount(String method, RuleCatalog.Rule rule, boolean safeMethods) {
        int count = 0;
        for (String verb : rule.listParam(safeMethods ? "safeValues" : "values")) {
            if (!verb.equals(method)) {
                count++;
            }
        }
        return count;
    }

    private static List<String> methodCaseList(String method, List<String> modes) {
        Set<String> out = new LinkedHashSet<>();
        for (String mode : modes) {
            String value;
            if ("lower".equalsIgnoreCase(mode)) {
                value = method.toLowerCase(Locale.ROOT);
            } else {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < method.length(); i++) {
                    char ch = method.charAt(i);
                    sb.append(i % 2 == 0 ? Character.toUpperCase(ch) : Character.toLowerCase(ch));
                }
                value = sb.toString();
            }
            if (!value.equals(method)) {
                out.add(value);
            }
        }
        return new ArrayList<>(out);
    }

    private static String expandHeaderValue(String value, TargetInfo target, UrlUtils.PathContext ctx) {
        String pathValue = target.path() + (target.query().isEmpty() ? "" : "?" + target.query());
        return expand(value, target, ctx, pathValue);
    }

    private static String expandPathTemplate(String template, TargetInfo target, UrlUtils.PathContext ctx) {
        return expand(template, target, ctx, target.path() + (target.query().isEmpty() ? "" : "?" + target.query()));
    }

    private static String expand(String template, TargetInfo target, UrlUtils.PathContext ctx, String pathValue) {
        if (template == null) {
            return "";
        }
        String clean = ctx.clean();
        String stripped = UrlUtils.stripLeadingSlashes(clean);
        String out = template;
        out = out.replace("{clean}", clean)
                .replace("{stripped}", stripped)
                .replace("{path}", pathValue)
                .replace("{parent}", ctx.parent())
                .replace("{last}", ctx.lastSegment())
                .replace("{prev}", ctx.previousSegment())
                .replace("{depth}", String.valueOf(ctx.depth()))
                .replace("{origin}", target.origin())
                .replace("{host}", target.netloc())
                .replace("{domain}", target.netloc())
                .replace("{UPPER(clean)}", clean.toUpperCase(Locale.ROOT))
                .replace("{PCT(last)}", UrlUtils.pctBytes(ctx.lastSegment()))
                .replace("{DOUBLE_FIRST_BYTE(last)}", UrlUtils.doublePctFirstByte(ctx.lastSegment()))
                .replace("{SLASH_TO_PCT(clean)}", stripped.replace("/", "%5c"))
                .replace("{REPEAT(../,depth)}", "../".repeat(Math.max(0, ctx.depth())))
                .replace("{REPEAT(..;/,depth)}", "..;/".repeat(Math.max(0, ctx.depth())))
                .replace("{REPEAT(%2e%2e/,depth)}", "%2e%2e/".repeat(Math.max(0, ctx.depth())));
        return out;
    }

    /** Canonical key used for per-template variant duplicate suppression. */
    public static String variantKey(Attempt attempt, RequestTemplate template) {
        String method = attempt.method() == null || attempt.method().isEmpty() ? template.method() : attempt.method();
        StringBuilder sb = new StringBuilder();
        sb.append(method).append('\n').append(attempt.url()).append('\n');
        for (Map.Entry<String, String> e : attempt.headers().entrySet()) {
            sb.append(e.getKey().toLowerCase(Locale.ROOT)).append(':').append(e.getValue()).append('\n');
        }
        sb.append("remove=").append(attempt.removeHeaders()).append('\n');
        sb.append("empty=").append(attempt.emptyBody()).append('\n');
        if (attempt.rawRequest() != null) {
            sb.append("raw=").append(sha256(attempt.rawRequest()));
        } else {
            byte[] body = attempt.emptyBody() ? new byte[0] : template.body();
            sb.append("body=").append(sha256(body));
        }
        return sha256(sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static String sha256(byte[] bytes) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(bytes);
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) {
                sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return Integer.toHexString(java.util.Arrays.hashCode(bytes));
        }
    }
}
