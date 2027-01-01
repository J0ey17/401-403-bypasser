package io.github.j0ey17.bypass.ui;

import burp.api.montoya.MontoyaApi;

import javax.swing.JOptionPane;
import java.awt.Component;
import java.awt.Frame;

/** Dialog helpers parented to Burp's suite frame when available. */
public final class UiDialogs {

    private UiDialogs() {
    }

    public static Component parent(MontoyaApi api, Component fallback) {
        try {
            Frame frame = api.userInterface().swingUtils().suiteFrame();
            if (frame != null) {
                return frame;
            }
        } catch (Exception ignored) {
        }
        return fallback;
    }

    public static void info(MontoyaApi api, Component fallback, String message, String title) {
        JOptionPane.showMessageDialog(parent(api, fallback), message, title, JOptionPane.INFORMATION_MESSAGE);
    }

    public static void warn(MontoyaApi api, Component fallback, String message, String title) {
        JOptionPane.showMessageDialog(parent(api, fallback), message, title, JOptionPane.WARNING_MESSAGE);
    }

    public static void error(MontoyaApi api, Component fallback, String message, String title) {
        JOptionPane.showMessageDialog(parent(api, fallback), message, title, JOptionPane.ERROR_MESSAGE);
    }

    public static boolean confirm(MontoyaApi api, Component fallback, String message, String title) {
        int result = JOptionPane.showConfirmDialog(parent(api, fallback), message, title,
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        return result == JOptionPane.OK_OPTION;
    }
}
