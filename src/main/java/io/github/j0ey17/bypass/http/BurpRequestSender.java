package io.github.j0ey17.bypass.http;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import io.github.j0ey17.bypass.model.HttpBytes;
import io.github.j0ey17.bypass.model.ScanResponse;

/** Sends raw request bytes through Burp's Montoya HTTP stack. */
public final class BurpRequestSender {

    private BurpRequestSender() {
    }

    public static ScanResponse send(MontoyaApi api, HttpService service, byte[] requestBytes) {
        if (service == null) {
            return ScanResponse.empty("No HTTP service");
        }
        HttpRequest request = HttpRequest.httpRequest(service, ByteArray.byteArray(requestBytes));
        return sendRequest(api, request);
    }

    public static ScanResponse sendRequest(MontoyaApi api, HttpRequest request) {
        HttpRequestResponse exchange = api.http().sendRequest(request);
        if (exchange == null || !exchange.hasResponse()) {
            return ScanResponse.empty("No Response");
        }
        HttpResponse response = exchange.response();
        if (response == null) {
            return ScanResponse.empty("No Response");
        }
        try {
            byte[] responseBytes = response.toByteArray().getBytes();
            byte[] body = response.body() != null ? response.body().getBytes() : new byte[0];
            int status = Short.toUnsignedInt(response.statusCode());
            String reason = response.reasonPhrase();
            String location = "";
            if (response.hasHeader("Location")) {
                String value = response.headerValue("Location");
                location = value == null ? "" : value;
            }
            String contentType = "";
            if (response.hasHeader("Content-Type")) {
                String value = response.headerValue("Content-Type");
                contentType = value == null ? "" : value;
            }
            return new ScanResponse(true, status, reason, location,
                    responseBytes, body, contentType, HttpBytes.sha256Hex16(body));
        } catch (Exception e) {
            api.logging().logToError("Failed to analyze HTTP response", e);
            return ScanResponse.empty("Error");
        }
    }
}
