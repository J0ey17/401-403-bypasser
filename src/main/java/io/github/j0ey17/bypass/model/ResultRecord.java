package io.github.j0ey17.bypass.model;

import java.util.List;

/** Lightweight metadata for one attempt; full bytes are retained separately only for findings/baselines. */
public record ResultRecord(
        String startedDateTime, long timeMs, String url, String method,
        Integer status, String statusText, String location,
        String finding, String reasonCode, String reason, String evidence, String summary,
        String group, String rule,
        List<Header> requestHeaders, String requestMime,
        List<QueryParam> queryParams, int requestBodyLen,
        List<Header> responseHeaders, String responseMime, int responseBodyLen,
        boolean retained, String bodyHash) {

    public ResultRecord {
        startedDateTime = startedDateTime == null ? "" : startedDateTime;
        url = url == null ? "" : url;
        method = method == null ? "" : method;
        statusText = statusText == null ? "" : statusText;
        location = location == null ? "" : location;
        finding = finding == null ? "" : finding;
        reasonCode = reasonCode == null ? "" : reasonCode;
        reason = reason == null ? "" : reason;
        evidence = evidence == null ? "" : evidence;
        summary = summary == null ? "" : summary;
        group = group == null ? "" : group;
        rule = rule == null ? "" : rule;
        requestHeaders = requestHeaders == null ? List.of() : List.copyOf(requestHeaders);
        requestMime = requestMime == null ? "application/octet-stream" : requestMime;
        queryParams = queryParams == null ? List.of() : List.copyOf(queryParams);
        responseHeaders = responseHeaders == null ? List.of() : List.copyOf(responseHeaders);
        responseMime = responseMime == null ? "text/plain" : responseMime;
        bodyHash = bodyHash == null ? "" : bodyHash;
    }

    public record Header(String name, String value) {
    }

    public record QueryParam(String name, String value) {
    }
}
