package io.github.j0ey17.bypass.http;

import io.github.j0ey17.bypass.model.Attempt;
import io.github.j0ey17.bypass.model.RequestTemplate;
import io.github.j0ey17.bypass.model.TargetInfo;
import io.github.j0ey17.bypass.payload.UrlUtils;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Serializes variant requests while preserving Host, HTTP version and raw body bytes. */
public final class RawRequestBuilder {

    private RawRequestBuilder() {
    }

    public static byte[] build(RequestTemplate template, Attempt attempt) {
        String method = attempt.method() != null && !attempt.method().isEmpty()
                ? attempt.method() : template.method();
        TargetInfo target = UrlUtils.parseTarget(attempt.url(), method);
        String path = target.path() + (target.query().isEmpty() ? "" : "?" + target.query());
        if (!path.startsWith("/")) {
            path = "/" + path;
        }
        List<String> headers = new ArrayList<>(template.headers());
        boolean hasHost = false;
        for (String line : headers) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase("host")) {
                hasHost = true;
                break;
            }
        }
        if (!hasHost) {
            headers = setHeader(headers, "Host", target.netloc());
        }
        for (Map.Entry<String, String> entry : attempt.headers().entrySet()) {
            headers = setHeader(headers, entry.getKey(), entry.getValue());
        }
        for (String name : attempt.removeHeaders()) {
            headers = removeHeader(headers, name);
        }
        boolean originalHasLength = false;
        for (String line : headers) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase("content-length")) {
                originalHasLength = true;
                break;
            }
        }
        headers = removeHeader(headers, "Content-Length");
        headers = removeHeader(headers, "Transfer-Encoding");
        byte[] body = attempt.emptyBody() ? new byte[0] : template.body();
        if (body.length > 0) {
            headers.add("Content-Length: " + body.length);
        } else if (originalHasLength || method.equalsIgnoreCase("POST")
                || method.equalsIgnoreCase("PUT") || method.equalsIgnoreCase("PATCH")) {
            headers.add("Content-Length: 0");
        }
        String version = template.httpVersion() == null || template.httpVersion().isEmpty()
                ? "HTTP/1.1" : template.httpVersion();
        String requestLine = method + " " + path + " " + version;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            out.write((requestLine + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
            for (String line : headers) {
                out.write((line + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
            }
            out.write("\r\n".getBytes(StandardCharsets.ISO_8859_1));
            out.write(body);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to build request", e);
        }
        return out.toByteArray();
    }

    public static List<String> setHeader(List<String> headers, String name, String value) {
        String lower = name.toLowerCase(Locale.ROOT);
        List<String> output = new ArrayList<>();
        boolean replaced = false;
        for (String line : headers) {
            int colon = line.indexOf(':');
            if (colon < 0) {
                output.add(line);
                continue;
            }
            String existing = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            if (existing.equals(lower)) {
                if (!replaced) {
                    output.add(name + ": " + value);
                    replaced = true;
                }
                continue;
            }
            output.add(line);
        }
        if (!replaced) {
            output.add(name + ": " + value);
        }
        return output;
    }

    public static List<String> removeHeader(List<String> headers, String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        List<String> output = new ArrayList<>();
        for (String line : headers) {
            int colon = line.indexOf(':');
            if (colon < 0 || !line.substring(0, colon).trim().toLowerCase(Locale.ROOT).equals(lower)) {
                output.add(line);
            }
        }
        return output;
    }
}
