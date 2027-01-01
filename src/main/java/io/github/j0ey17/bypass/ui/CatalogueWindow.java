package io.github.j0ey17.bypass.ui;

import burp.api.montoya.MontoyaApi;
import io.github.j0ey17.bypass.core.SettingsStore;

import javax.swing.JDialog;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.Frame;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;

/** Dedicated non-modal Ruleset / Catalogue window. */
public final class CatalogueWindow extends JDialog {

    private static final String K_X = "ui.catalogue.x";
    private static final String K_Y = "ui.catalogue.y";
    private static final String K_W = "ui.catalogue.width";
    private static final String K_H = "ui.catalogue.height";

    private final SettingsStore store;

    public CatalogueWindow(MontoyaApi api, SettingsStore store) {
        super(ownerFrame(api), "401/403 Ruleset / Catalogue — v" + io.github.j0ey17.bypass.Bypass403Extension.VERSION, false);
        this.store = store;
        setDefaultCloseOperation(HIDE_ON_CLOSE);
        setLayout(new BorderLayout());
        add(new RulesetCataloguePanel(), BorderLayout.CENTER);
        setMinimumSize(new Dimension(700, 480));
        setSize(store.loadInt(K_W, 1060), store.loadInt(K_H, 780));
        int x = store.loadInt(K_X, Integer.MIN_VALUE);
        int y = store.loadInt(K_Y, Integer.MIN_VALUE);
        if (x != Integer.MIN_VALUE && y != Integer.MIN_VALUE) {
            setLocation(x, y);
        } else {
            setLocationRelativeTo(ownerFrame(api));
        }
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

    public void showWindow() {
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
