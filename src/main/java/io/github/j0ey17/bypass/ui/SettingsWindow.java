package io.github.j0ey17.bypass.ui;

import burp.api.montoya.MontoyaApi;
import io.github.j0ey17.bypass.core.ExtensionController;
import io.github.j0ey17.bypass.core.ScanConfig;
import io.github.j0ey17.bypass.core.SettingsStore;

import javax.swing.JDialog;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.Frame;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;

/** Separate non-modal Settings window hosting the SettingsPanel. */
public final class SettingsWindow extends JDialog {

    private static final String K_X = "ui.settings.x";
    private static final String K_Y = "ui.settings.y";
    private static final String K_W = "ui.settings.width";
    private static final String K_H = "ui.settings.height";

    private final SettingsPanel panel;
    private final SettingsStore store;
    private final ExtensionController controller;

    public SettingsWindow(MontoyaApi api, ExtensionController controller,
                          SettingsPanel panel, SettingsStore store) {
        super(ownerFrame(api), "401/403 Settings — v" + io.github.j0ey17.bypass.Bypass403Extension.VERSION, false);
        this.panel = panel;
        this.store = store;
        this.controller = controller;
        setDefaultCloseOperation(HIDE_ON_CLOSE);
        setLayout(new BorderLayout());
        add(panel, BorderLayout.CENTER);
        setMinimumSize(new Dimension(620, 420));
        setSize(store.loadInt(K_W, 840), store.loadInt(K_H, 680));
        int x = store.loadInt(K_X, Integer.MIN_VALUE);
        int y = store.loadInt(K_Y, Integer.MIN_VALUE);
        if (x != Integer.MIN_VALUE && y != Integer.MIN_VALUE) {
            setLocation(x, y);
        } else {
            setLocationRelativeTo(ownerFrame(api));
        }
        panel.saveButton().addActionListener(e -> saveFromPanel(api));
        panel.resetButton().addActionListener(e -> {
            ScanConfig defaults = ScanConfig.defaults();
            panel.load(defaults);
            controller.saveSettings(defaults);
        });
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                saveBounds();
            }
        });
    }

    private static Frame ownerFrame(MontoyaApi api) {
        try {
            return api.userInterface().swingUtils().suiteFrame();
        } catch (Exception e) {
            return null;
        }
    }

    private void saveFromPanel(MontoyaApi api) {
        try {
            ScanConfig config = panel.readConfig();
            panel.load(config);
            controller.saveSettings(config);
        } catch (IllegalArgumentException e) {
            UiDialogs.warn(api, this, e.getMessage(), "Invalid settings");
        }
    }

    public void setInputsEnabled(boolean enabled) {
        panel.setInputsEnabled(enabled);
    }

    public void showWindow(boolean running) {
        panel.setInputsEnabled(!running);
        setVisible(true);
        toFront();
    }

    private void saveBounds() {
        store.saveInt(K_X, getX());
        store.saveInt(K_Y, getY());
        store.saveInt(K_W, getWidth());
        store.saveInt(K_H, getHeight());
    }
}
