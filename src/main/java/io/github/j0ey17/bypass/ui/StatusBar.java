package io.github.j0ey17.bypass.ui;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import java.awt.BorderLayout;
import java.awt.Dimension;

/** Single-line status bar: short state + progress bar only. */
public final class StatusBar extends JPanel {

    private final JLabel stateLabel = new JLabel("Ready");
    private final JProgressBar progressBar = new JProgressBar(0, 100);

    public StatusBar() {
        super(new BorderLayout(8, 0));
        progressBar.setStringPainted(true);
        progressBar.setString("0 / 0");
        progressBar.setPreferredSize(new Dimension(200, 16));
        add(stateLabel, BorderLayout.WEST);
        add(progressBar, BorderLayout.EAST);
        setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
    }

    public void setState(String state) {
        setState(state, null);
    }

    public void setState(String state, String tooltip) {
        stateLabel.setText(state == null ? "" : state);
        stateLabel.setToolTipText(tooltip);
    }

    public void setProgress(int sent, int total) {
        if (total <= 0) {
            progressBar.setMaximum(1);
            progressBar.setValue(0);
            progressBar.setString("0 / 0");
            return;
        }
        progressBar.setMaximum(total);
        progressBar.setValue(Math.min(sent, total));
        progressBar.setString(sent + " / " + total);
    }
}
