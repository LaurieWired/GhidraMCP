package com.lauriewired;

import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.IOException;
import java.net.BindException;

import javax.swing.Icon;
import javax.swing.JLabel;

import com.lauriewired.ghidramcp.gui.GuiProgramProvider;
import com.lauriewired.ghidramcp.http.BackendHttpServer;

import docking.options.OptionsService;
import generic.theme.GThemeDefaults.Colors.Messages;
import generic.theme.GThemeDefaults.Colors.Palette;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.framework.options.Options;
import ghidra.framework.options.OptionsChangeListener;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.util.Msg;
import ghidra.util.Swing;

@PluginInfo(
	status = PluginStatus.RELEASED,
	packageName = ghidra.app.DeveloperPluginPackage.NAME,
	category = PluginCategoryNames.ANALYSIS,
	shortDescription = "GhidraMCP backend",
	description = "Serves the current program to the ghidra-mcp MCP server over a loopback-only " +
		"HTTP backend. Port configurable via Tool Options."
)
public class GhidraMCPPlugin extends Plugin implements OptionsChangeListener {

	private static final String OPTION_CATEGORY_NAME = "GhidraMCP HTTP Server";
	private static final String PORT_OPTION_NAME = "Server Port";
	private static final String PORT_RANGE_OPTION_NAME = "Port Range Size";
	private static final int DEFAULT_PORT = 8080;
	// Each CodeBrowser window runs its own backend, but the windows share the saved tool options,
	// so they all ask for the same port. 8080-8089 by default, the range a client can scan.
	private static final int DEFAULT_PORT_RANGE_SIZE = 10;
	private static final int MAX_PORT_RANGE_SIZE = 1000;

	private BackendHttpServer backend;
	// Status bar: "MCP" with a green dot and the port while the backend listens, a red dot and
	// "off" when it could not start. Click it for the options.
	private final JLabel statusLabel = new JLabel();

	public GhidraMCPPlugin(PluginTool tool) {
		super(tool);
		Options options = tool.getOptions(OPTION_CATEGORY_NAME);
		options.registerOption(PORT_OPTION_NAME, DEFAULT_PORT, null,
			"The loopback port the GhidraMCP backend tries first. Changes apply at once.");
		options.registerOption(PORT_RANGE_OPTION_NAME, DEFAULT_PORT_RANGE_SIZE, null,
			"How many ports, from Server Port upwards, the backend may use: it takes the first free " +
				"one (another CodeBrowser window or another application may hold the others). " +
				"1 = only Server Port. /health names the program each backend serves. Changes apply " +
				"at once.");
	}

	@Override
	protected void init() {
		super.init();
		tool.getOptions(OPTION_CATEGORY_NAME).addOptionsChangeListener(this);
		statusLabel.addMouseListener(new MouseAdapter() {
			@Override
			public void mouseClicked(MouseEvent e) {
				OptionsService service = tool.getService(OptionsService.class);
				if (service != null) {
					service.showOptionsDialog(OPTION_CATEGORY_NAME, "");
				}
			}
		});
		// The status bar measures an item once, when it is added: size the label for its widest text.
		statusLabel.setIcon(new DotIcon(Palette.GRAY));
		statusLabel.setText("MCP 65535");
		Dimension size = statusLabel.getPreferredSize();
		statusLabel.setPreferredSize(size);
		statusLabel.setMinimumSize(size);
		statusLabel.setText("MCP");
		tool.addStatusComponent(statusLabel, true, true);
		backend = new BackendHttpServer(new GuiProgramProvider(tool));
		startBackend();
	}

	private void showStatus(int port, String problem) {
		Swing.runIfSwingOrRunLater(() -> {
			boolean on = port > 0;
			statusLabel.setIcon(new DotIcon(on ? Palette.GREEN : Messages.ERROR));
			statusLabel.setText(on ? "MCP " + port : "MCP off");
			statusLabel.setToolTipText(on
					? "GhidraMCP backend listening on 127.0.0.1:" + port + ". Click for the options."
					: "GhidraMCP backend not running" + (problem != null ? ": " + problem : "") +
						". Click for the options.");
		});
	}

	/** A small filled circle, the colour of the backend's state. */
	private record DotIcon(Color color) implements Icon {
		@Override
		public void paintIcon(Component c, Graphics g, int x, int y) {
			Graphics2D g2 = (Graphics2D) g.create();
			g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
			g2.setColor(color);
			g2.fillOval(x + 1, y + 1, getIconWidth() - 2, getIconHeight() - 2);
			g2.dispose();
		}

		@Override
		public int getIconWidth() {
			return 10;
		}

		@Override
		public int getIconHeight() {
			return 10;
		}
	}

	private void startBackend() {
		if (backend == null) {
			return;
		}
		Options options = tool.getOptions(OPTION_CATEGORY_NAME);
		int port = options.getInt(PORT_OPTION_NAME, DEFAULT_PORT);
		int tries = Math.max(1, Math.min(options.getInt(PORT_RANGE_OPTION_NAME, DEFAULT_PORT_RANGE_SIZE),
			MAX_PORT_RANGE_SIZE));
		IOException failure = null;
		for (int i = 0; i < tries && port + i <= 65535; i++) {
			try {
				backend.start(port + i);
				if (i > 0) {
					Msg.info(this, "GhidraMCP: port " + port + " is in use; using " + (port + i) + ".");
				}
				showStatus(backend.getPort(), null);
				return;
			}
			catch (BindException e) {
				failure = e;  // taken: try the next one
			}
			catch (IOException e) {
				failure = e;
				break;
			}
		}
		showStatus(-1, (tries > 1 ? "ports " + port + "-" + Math.min(port + tries - 1, 65535) : "port " + port) +
			" in use");
		Msg.error(this, "Could not start the GhidraMCP backend on 127.0.0.1:" + port +
			(tries > 1 ? "-" + Math.min(port + tries - 1, 65535) : "") +
			". Is it in use (for example by another CodeBrowser window)? Raise \"" + PORT_RANGE_OPTION_NAME +
			"\" or pick another \"" + PORT_OPTION_NAME + "\" in Tool Options.", failure);
	}

	@Override
	public void optionsChanged(ToolOptions options, String optionName, Object oldValue,
			Object newValue) {
		if (PORT_OPTION_NAME.equals(optionName) || PORT_RANGE_OPTION_NAME.equals(optionName)) {
			startBackend();
		}
	}

	@Override
	protected void dispose() {
		tool.getOptions(OPTION_CATEGORY_NAME).removeOptionsChangeListener(this);
		tool.removeStatusComponent(statusLabel);
		if (backend != null) {
			backend.stop();
			backend = null;
		}
		super.dispose();
	}
}
