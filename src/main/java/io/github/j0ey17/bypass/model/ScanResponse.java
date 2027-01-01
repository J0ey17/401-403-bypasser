package io.github.j0ey17.bypass.model;

/** Result of sending one HTTP request through Burp. */
public record ScanResponse(boolean hasResponse, Integer status, String reason,
                           String location, byte[] responseBytes, byte[] bodyBytes,
                           String contentType, String bodyHash, int rowNumber) {

    public ScanResponse(boolean hasResponse, Integer status, String reason,
                        String location, byte[] responseBytes, byte[] bodyBytes,
                        String contentType, String bodyHash) {
        this(hasResponse, status, reason, location, responseBytes, bodyBytes,
                contentType, bodyHash, 0);
    }

    public ScanResponse {
        reason = reason == null ? "" : reason;
        location = location == null ? "" : location;
        responseBytes = HttpBytes.copy(responseBytes);
        bodyBytes = HttpBytes.copy(bodyBytes);
        contentType = contentType == null ? "" : contentType;
        bodyHash = bodyHash == null ? "" : bodyHash;
    }

    public static ScanResponse empty(String reason) {
        return new ScanResponse(false, null, reason, "", null, null, "", "", 0);
    }

    public ScanResponse withRowNumber(int row) {
        return new ScanResponse(hasResponse, status, reason, location, responseBytes,
                bodyBytes, contentType, bodyHash, row);
    }

    public int bodyLen() {
        return bodyBytes == null ? 0 : bodyBytes.length;
    }
}
