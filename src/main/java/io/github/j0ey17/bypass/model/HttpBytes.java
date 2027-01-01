package io.github.j0ey17.bypass.model;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

/** Byte-level helpers shared by request construction and classification. */
public final class HttpBytes {

    private HttpBytes() {
    }

    public static byte[] copy(byte[] data) {
        return data == null ? new byte[0] : java.util.Arrays.copyOf(data, data.length);
    }

    public static byte[] truncate(byte[] data, int maxBytes) {
        if (data == null) {
            return new byte[0];
        }
        if (data.length <= maxBytes) {
            return java.util.Arrays.copyOf(data, data.length);
        }
        return java.util.Arrays.copyOf(data, maxBytes);
    }

    public static String sha256Hex16(byte[] data) {
        if (data == null) {
            return "";
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(data);
            StringBuilder sb = new StringBuilder(16);
            for (int i = 0; i < 8; i++) {
                sb.append(String.format("%02x", hash[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /** Decode a Transfer-Encoding: chunked body. Returns the original bytes when parsing fails. */
    public static byte[] dechunk(byte[] raw) {
        if (raw == null || raw.length == 0) {
            return new byte[0];
        }
        int pos = 0;
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        try {
            while (pos < raw.length) {
                int lineEnd = indexOfCrlf(raw, pos);
                if (lineEnd < 0) {
                    return raw;
                }
                String sizeLine = new String(raw, pos, lineEnd - pos, StandardCharsets.ISO_8859_1);
                int semi = sizeLine.indexOf(';');
                if (semi >= 0) {
                    sizeLine = sizeLine.substring(0, semi);
                }
                int size = Integer.parseInt(sizeLine.trim(), 16);
                pos = lineEnd + 2;
                if (size == 0) {
                    return out.toByteArray();
                }
                if (pos + size > raw.length) {
                    return raw;
                }
                out.write(raw, pos, size);
                pos += size;
                if (pos + 2 <= raw.length && raw[pos] == '\r' && raw[pos + 1] == '\n') {
                    pos += 2;
                }
            }
        } catch (Exception e) {
            return raw;
        }
        return out.size() > 0 ? out.toByteArray() : raw;
    }

    private static int indexOfCrlf(byte[] data, int from) {
        for (int i = from; i + 1 < data.length; i++) {
            if (data[i] == '\r' && data[i + 1] == '\n') {
                return i;
            }
        }
        return -1;
    }

    public static boolean looksBinary(byte[] data, String mimeType) {
        if (mimeType != null) {
            String lower = mimeType.toLowerCase(java.util.Locale.ROOT);
            for (String hint : new String[]{"application/octet-stream", "image/", "audio/",
                    "video/", "zip", "gzip", "pdf"}) {
                if (lower.contains(hint)) {
                    return true;
                }
            }
        }
        if (data == null) {
            return false;
        }
        try {
            StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(data));
            return false;
        } catch (Exception e) {
            return true;
        }
    }

    public static String decodeUtf8OrLatin1(byte[] data) {
        if (data == null) {
            return "";
        }
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(data)).toString();
        } catch (Exception e) {
            return new String(data, StandardCharsets.ISO_8859_1);
        }
    }

    public static String base64(byte[] data) {
        return Base64.getEncoder().encodeToString(data == null ? new byte[0] : data);
    }
}
