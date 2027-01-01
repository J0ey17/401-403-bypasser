package io.github.j0ey17.bypass.model;

/** URL components used by payload generators. */
public record TargetInfo(String url, String scheme, String netloc, String path,
                         String query, String origin, String method) {
}
