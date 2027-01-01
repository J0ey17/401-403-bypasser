package io.github.j0ey17.bypass.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.j0ey17.bypass.core.ExtensionController;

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
        // Capture the selected exchanges now, but defer RequestTemplate conversion
        // until the user clicks the item so opening the context menu stays lightweight.
        List<HttpRequestResponse> captured = List.copyOf(messages);
        JMenuItem item = new JMenuItem("Send to Authorization-Check Engine");
        item.addActionListener(e -> controller.enqueue(
                UiDialogs.parent(api, null), captured));
        return List.of(item);
    }
}
