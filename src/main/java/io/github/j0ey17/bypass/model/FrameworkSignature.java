package io.github.j0ey17.bypass.model;

/** Status + body hash pair used to suppress origin soft-404/SPA responses. */
public record FrameworkSignature(Integer status, String bodyHash) {
    public FrameworkSignature {
        bodyHash = bodyHash == null ? "" : bodyHash;
    }

    public boolean matches(ScanResponse response) {
        return response != null && response.status() != null
                && status != null && status.equals(response.status())
                && !bodyHash.isEmpty() && bodyHash.equals(response.bodyHash());
    }
}
