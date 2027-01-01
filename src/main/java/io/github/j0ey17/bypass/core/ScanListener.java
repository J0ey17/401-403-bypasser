package io.github.j0ey17.bypass.core;

/** Callbacks from the scan worker; implementations must marshal Swing updates to the EDT. */
public interface ScanListener {

    void onRow(int rowNumber, String variantRequest, String baselineResponse,
               String variantResponse, String finding, String classificationSummary,
               String message);

    void onProgress(int sentRequests, int totalRequests);

    void onLog(String message);

    void onFinished(String summary, boolean stopped, boolean failed);

    void onError(String message);
}
