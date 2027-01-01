package io.github.j0ey17.bypass.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.j0ey17.bypass.core.ExtensionController;
import io.github.j0ey17.bypass.model.RequestTemplate;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

/** Adds "Send to Authorization-Check Engine" only when an HTTP request is selected. */
public final class BypassContextMenuProvider implements ContextMenuItemsProvider {

    private final MontoyaApi api;
    private final ExtensionController controller;

    public BypassContextMenuProvider(MontoyaApi api, ExtensionController controller) {
        this.api = api;
        this.controller = controller;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> messages = new ArrayList<>();
        try {
            List<HttpRequestResponse> selected = event.selectedRequestResponses();
            if (selected != null && !selected.isEmpty()) {
                messages.addAll(selected);
            } else {
                event.messageEditorRequestResponse().ifPresent(editor -> {
                    if (editor != null && editor.requestResponse() != null) {
                        messages.add(editor.requestResponse());
                    }
                });
            }
        } catch (Exception e) {
            return List.of();
        }
        if (messages.isEmpty()) {
            return List.of();
        }
        // Capture immutable template snapshots now: selectedRequestResponses() objects
        // should not be relied upon after the context-menu event has finished.
        List<RequestTemplate> templates = new ArrayList<>();
        int invalid = 0;
        for (HttpRequestResponse exchange : messages) {
            try {
                if (exchange == null || exchange.request() == null) {
                    invalid++;
                    continue;
                }
                templates.add(RequestTemplate.fromHttpRequest(exchange.request()));
            } catch (Exception e) {
                invalid++;
                api.logging().logToError("Failed to capture selected context-menu request", e);
            }
        }
        int total = messages.size();
        String label = invalid == 0
                ? "Send to Authorization-Check Engine"
                : "Send to Authorization-Check Engine (" + templates.size() + "/" + total + ")";
        JMenuItem item = new JMenuItem(label);
        List<RequestTemplate> capturedTemplates = List.copyOf(templates);
        int capturedInvalid = invalid;
        item.addActionListener(e -> controller.enqueueTemplates(
                UiDialogs.parent(api, null), capturedTemplates, capturedInvalid, total));
        return List.of(item);
    }
}
