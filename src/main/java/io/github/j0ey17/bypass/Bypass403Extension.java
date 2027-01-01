package io.github.j0ey17.bypass;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import io.github.j0ey17.bypass.core.ExtensionController;
import io.github.j0ey17.bypass.core.SettingsStore;
import io.github.j0ey17.bypass.ui.BypassContextMenuProvider;
import io.github.j0ey17.bypass.ui.MainPanel;

/** 401/403 Bypass Extension — Java 21 + Montoya API 2026.7. */
public final class Bypass403Extension implements BurpExtension {

    /** Stable extension name used as persisted-data identity; do not change across releases. */
    public static final String NAME = "401/403 Bypass Extension";
    public static final String VERSION = "2.7.0";
    public static final String AUTHOR = "Shantanu Saxena";
    public static final String CREDITS = "Coded with DeepSeek";
    public static final String SUMMARY =
            "Baseline-first 401/403 authorization bypass testing for Burp Suite: catalog-driven "
                    + "technique repertoire, Fast/Balanced/In-Depth scan levels, persistent runs with "
                    + "full request/response evidence, and a searchable technique catalogue.";

    public Bypass403Extension() {
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);
        SettingsStore settingsStore = new SettingsStore(api.persistence().preferences());
        ExtensionController controller = new ExtensionController(api, settingsStore);
        MainPanel mainPanel = new MainPanel(api, controller, settingsStore);
        controller.setMainPanel(mainPanel);

        api.userInterface().registerSuiteTab("401/403 v" + VERSION, mainPanel);
        api.userInterface().registerSettingsPanel(controller.settingsPanel());
        api.userInterface().registerContextMenuItemsProvider(
                new BypassContextMenuProvider(api, controller));
        api.extension().registerUnloadingHandler(controller::shutdown);

        api.logging().logToOutput(NAME + " v" + VERSION);
        api.logging().logToOutput("Author: " + AUTHOR + " (@j0ey17)");
        api.logging().logToOutput(SUMMARY);
    }
}
