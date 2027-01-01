package io.github.j0ey17.bypass.model;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** One candidate request built from a queued request template. */
public record Attempt(String group, String id, String name, String url,
                      String method, Map<String, String> headers,
                      List<String> removeHeaders, boolean emptyBody,
                      String origin, String baselineKey, byte[] rawRequest) {

    public Attempt {
        group = group == null ? "" : group;
        id = id == null ? "" : id;
        name = name == null ? "" : name;
        url = url == null ? "" : url;
        headers = headers == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(headers));
        removeHeaders = removeHeaders == null ? List.of() : List.copyOf(removeHeaders);
        rawRequest = rawRequest == null ? null : Arrays.copyOf(rawRequest, rawRequest.length);
    }

    public static Attempt simple(String group, String id, String name, String url, String method) {
        return new Attempt(group, id, name, url, method, Map.of(), List.of(), false, "", "", null);
    }

    public static Attempt withHeaders(String group, String id, String name, String url,
                                      String method, Map<String, String> headers) {
        return new Attempt(group, id, name, url, method, headers, List.of(), false, "", "", null);
    }

    @Override
    public byte[] rawRequest() {
        return rawRequest == null ? null : Arrays.copyOf(rawRequest, rawRequest.length);
    }
}
