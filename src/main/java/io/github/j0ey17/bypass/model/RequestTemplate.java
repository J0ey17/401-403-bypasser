package io.github.j0ey17.bypass.model;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/** Immutable snapshot of a queued request. */
public record RequestTemplate(String method, String url, String origin, String path,
                              String query, List<String> headers, byte[] body,
                              byte[] rawRequest, String httpVersion, HttpService service) {

    public RequestTemplate {
        method = method == null || method.isEmpty() ? "GET" : method;
        url = url == null ? "" : url;
        origin = origin == null ? "" : origin;
        path = path == null || path.isEmpty() ? "/" : path;
        query = query == null ? "" : query;
        headers = headers == null ? List.of() : List.copyOf(headers);
        body = HttpBytes.copy(body);
        rawRequest = HttpBytes.copy(rawRequest);
        httpVersion = httpVersion == null || httpVersion.isEmpty() ? "HTTP/1.1" : httpVersion;
    }

    public static RequestTemplate fromHttpRequest(HttpRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("request is null");
        }
        HttpService service = request.httpService();
        if (service == null) {
            HttpRequest reconstructed = HttpRequest.httpRequestFromUrl(request.url());
            service = reconstructed.httpService();
        }
        if (service == null) {
            throw new IllegalArgumentException("request has no HTTP service");
        }
        String scheme = service.secure() ? "https" : "http";
        String host = service.host() == null ? "" : service.host();
        if (host.contains(":") && !host.startsWith("[")) {
            host = "[" + host + "]";
        }
        int port = service.port();
        int defaultPort = service.secure() ? 443 : 80;
        String netloc = port == defaultPort || port <= 0 ? host : host + ":" + port;
        String origin = scheme + "://" + netloc;

        String path = request.pathWithoutQuery();
        if (path == null || path.isEmpty()) {
            path = "/";
        }
        String query = request.query();
        if (query == null) {
            query = "";
        }
        String url = origin + path + (query.isEmpty() ? "" : "?" + query);

        List<String> headerLines = new ArrayList<>();
        boolean chunked = false;
        for (HttpHeader header : request.headers()) {
            String line = header.name() + ": " + header.value();
            headerLines.add(line);
            if (header.name().equalsIgnoreCase("Transfer-Encoding")
                    && header.value().toLowerCase(Locale.ROOT).contains("chunked")) {
                chunked = true;
            }
        }

        byte[] raw = request.toByteArray().getBytes();
        byte[] rawBody = request.body() != null ? request.body().getBytes() : new byte[0];
        byte[] body = chunked ? HttpBytes.dechunk(rawBody) : rawBody;

        String httpVersion = request.httpVersion();
        if (httpVersion == null || httpVersion.isEmpty()) {
            httpVersion = "HTTP/1.1";
        }
        return new RequestTemplate(
                request.method(), url, origin, path, query, headerLines,
                body, raw, httpVersion, service);
    }

    /**
     * Minimal optional queue de-duplication key: HTTP method + full URL only.
     * Headers, body, cookies and service are intentionally ignored; complete
     * request deduplication is expected to be handled by a separate pipeline
     * extension.
     */
    public String queueKey() {
        return method + "|" + url;
    }

    public byte[] rawRequestCopy() {
        return Arrays.copyOf(rawRequest, rawRequest.length);
    }

    public static byte[] encodeHeaderBlock(List<String> lines) {
        StringBuilder sb = new StringBuilder();
        for (String line : lines) {
            sb.append(line).append("\r\n");
        }
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }
}
