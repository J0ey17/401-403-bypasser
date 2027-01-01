package io.github.j0ey17.bypass.payload;

import io.github.j0ey17.bypass.model.RequestTemplate;
import io.github.j0ey17.bypass.model.TargetInfo;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** URL/path helpers ported from the v1.9 Python implementation. */
public final class UrlUtils {

    private UrlUtils() {
    }

    public record PathContext(String clean, List<String> parts, int last, Integer previous,
                              String parent, String lastSegment, String previousSegment,
                              int depth) {
    }

    public static TargetInfo parseTarget(String url, String method) {
        String value = url == null ? "" : url;
        String scheme = "http";
        String netloc = "";
        String path = "/";
        String query = "";
        boolean parsed = false;
        try {
            URI uri = URI.create(value);
            if (uri.getScheme() != null) {
                scheme = uri.getScheme();
            }
            if (uri.getRawAuthority() != null) {
                netloc = uri.getRawAuthority();
            } else if (uri.getAuthority() != null) {
                netloc = uri.getAuthority();
            }
            if (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) {
                path = uri.getRawPath();
            }
            if (uri.getRawQuery() != null) {
                query = uri.getRawQuery();
            }
            parsed = uri.getRawAuthority() != null || uri.getScheme() != null;
        } catch (Exception ignored) {
            parsed = false;
        }
        if (!parsed) {
            int schemeIdx = value.indexOf("://");
            int authorityStart = 0;
            if (schemeIdx >= 0) {
                scheme = value.substring(0, schemeIdx);
                authorityStart = schemeIdx + 3;
            }
            int slash = value.indexOf('/', authorityStart);
            int q = value.indexOf('?', authorityStart);
            int authorityEnd;
            if (slash < 0 && q < 0) {
                authorityEnd = value.length();
            } else if (slash < 0) {
                authorityEnd = q;
            } else if (q < 0) {
                authorityEnd = slash;
            } else {
                authorityEnd = Math.min(slash, q);
            }
            netloc = value.substring(authorityStart, authorityEnd);
            if (slash >= 0) {
                int pathEnd = q >= 0 ? q : value.length();
                if (pathEnd > slash) {
                    path = value.substring(slash, pathEnd);
                }
            }
            if (q >= 0) {
                query = value.substring(q + 1);
            }
        }
        if (path == null || path.isEmpty()) {
            path = "/";
        }
        if (query == null) {
            query = "";
        }
        String origin = scheme + "://" + netloc;
        String effectiveMethod = method == null || method.isEmpty() ? "GET" : method;
        return new TargetInfo(value, scheme, netloc, path, query, origin, effectiveMethod);
    }

    public static TargetInfo targetFromTemplate(RequestTemplate template) {
        String origin = template.origin();
        String scheme = origin.contains("://") ? origin.substring(0, origin.indexOf("://")) : "http";
        String netloc = origin.contains("://") ? origin.substring(origin.indexOf("://") + 3) : "";
        return new TargetInfo(template.url(), scheme, netloc, template.path(),
                template.query(), origin, template.method());
    }

    public static String urlWithPath(TargetInfo target, String path) {
        return urlWithPath(target, path, target.query());
    }

    public static String urlWithPath(TargetInfo target, String path, String query) {
        String effectivePath = path == null || path.isEmpty() ? "/" : path;
        if (!effectivePath.startsWith("/")) {
            effectivePath = "/" + effectivePath;
        }
        String effectiveQuery = query == null ? "" : query;
        String suffix = effectiveQuery.isEmpty() ? "" : "?" + effectiveQuery;
        return target.origin() + effectivePath + suffix;
    }

    public static String joinPath(String parent, String segment) {
        return parent + "/" + segment;
    }

    public static PathContext splitPathCtx(String rawPath) {
        String path = rawPath == null || rawPath.isEmpty() ? "/" : rawPath;
        String clean;
        if (path.length() <= 1) {
            clean = path;
        } else {
            int end = path.length();
            while (end > 0 && path.charAt(end - 1) == '/') {
                end--;
            }
            clean = path.substring(0, end);
        }
        String[] split = clean.split("/", -1);
        List<String> parts = List.of(split);
        List<Integer> indexes = new ArrayList<>();
        for (int i = 0; i < parts.size(); i++) {
            if (!parts.get(i).isEmpty()) {
                indexes.add(i);
            }
        }
        if (indexes.isEmpty()) {
            return new PathContext(clean, parts, -1, null, "", "", "", 0);
        }
        int last = indexes.get(indexes.size() - 1);
        Integer previous = indexes.size() > 1 ? indexes.get(indexes.size() - 2) : null;
        String parent = String.join("/", parts.subList(0, last));
        String lastSegment = parts.get(last);
        String previousSegment = previous != null ? parts.get(previous) : lastSegment;
        return new PathContext(clean, parts, last, previous, parent,
                lastSegment, previousSegment, indexes.size());
    }

    public static String pctBytes(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            sb.append(String.format(Locale.ROOT, "%%%02x", b & 0xff));
        }
        return sb.toString();
    }

    public static String pctEncodeFirstCharacter(String value) {
        if (value == null || value.isEmpty()) {
            return value == null ? "" : value;
        }
        byte[] raw = value.substring(0, 1).getBytes(StandardCharsets.UTF_8);
        if (raw.length == 0) {
            return value;
        }
        return String.format(Locale.ROOT, "%%%02x", raw[0] & 0xff) + value.substring(1);
    }

    public static String pctFirstByte(String value) {
        if (value == null || value.isEmpty()) {
            return value == null ? "" : value;
        }
        byte[] raw = value.getBytes(StandardCharsets.UTF_8);
        if (raw.length == 0) {
            return value;
        }
        return String.format(Locale.ROOT, "%%%02x", raw[0] & 0xff) + value.substring(1);
    }

    public static String doublePctFirstByte(String value) {
        if (value == null || value.isEmpty()) {
            return value == null ? "" : value;
        }
        byte[] raw = value.getBytes(StandardCharsets.UTF_8);
        if (raw.length == 0) {
            return value;
        }
        return String.format(Locale.ROOT, "%%25%02x", raw[0] & 0xff) + value.substring(1);
    }

    public static String stripLeadingSlashes(String value) {
        if (value == null) {
            return "";
        }
        int i = 0;
        while (i < value.length() && value.charAt(i) == '/') {
            i++;
        }
        return value.substring(i);
    }
}
