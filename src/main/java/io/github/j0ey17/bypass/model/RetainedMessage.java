package io.github.j0ey17.bypass.model;

import burp.api.montoya.http.HttpService;

import java.util.Arrays;

/** Full request/response bytes retained for a finding or baseline row. */
public record RetainedMessage(HttpService service, byte[] requestBytes, byte[] responseBytes,
                              boolean requestTruncated, boolean responseTruncated) {

    public RetainedMessage {
        requestBytes = requestBytes == null ? null : Arrays.copyOf(requestBytes, requestBytes.length);
        responseBytes = responseBytes == null ? null : Arrays.copyOf(responseBytes, responseBytes.length);
    }

    @Override
    public byte[] requestBytes() {
        return requestBytes == null ? null : Arrays.copyOf(requestBytes, requestBytes.length);
    }

    @Override
    public byte[] responseBytes() {
        return responseBytes == null ? null : Arrays.copyOf(responseBytes, responseBytes.length);
    }
}
