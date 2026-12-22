package com.lauriewired;

import java.io.IOException;
import java.net.BindException;

import com.lauriewired.ghidramcp.gui.GuiProgramProvider;
import com.lauriewired.ghidramcp.http.BackendHttpServer;

import ghidra.app.plugin.PluginCategoryNames;
import ghidra.framework.options.Options;
import ghidra.framework.options.OptionsChangeListener;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.util.Msg;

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
	private static final String PORTS_OPTION_NAME = "Ports To Try";
	private static final int DEFAULT_PORT = 8080;
	// Each CodeBrowser window runs its own backend, but the windows share the saved tool options,
	// so they all ask for the same port. 8080-8089 by default, the range a client can scan.
	private static final int DEFAULT_PORTS_TO_TRY = 10;
	private static final int MAX_PORTS_TO_TRY = 1000;

	private BackendHttpServer backend;

	public GhidraMCPPlugin(PluginTool tool) {
		super(tool);
		Options options = tool.getOptions(OPTION_CATEGORY_NAME);
		options.registerOption(PORT_OPTION_NAME, DEFAULT_PORT, null,
			"The loopback port the GhidraMCP backend tries first. Changes apply at once.");
		options.registerOption(PORTS_OPTION_NAME, DEFAULT_PORTS_TO_TRY, null,
			"How many ports to try, from Server Port upwards, when a port is taken (for example by " +
				"another CodeBrowser window or another application). 1 = only Server Port. " +
				"/health names the program each backend serves. Changes apply at once.");
	}

	@Override
	protected void init() {
		super.init();
		tool.getOptions(OPTION_CATEGORY_NAME).addOptionsChangeListener(this);
		backend = new BackendHttpServer(new GuiProgramProvider(tool));
		startBackend();
	}

	private void startBackend() {
		if (backend == null) {
			return;
		}
		Options options = tool.getOptions(OPTION_CATEGORY_NAME);
		int port = options.getInt(PORT_OPTION_NAME, DEFAULT_PORT);
		int tries = Math.max(1, Math.min(options.getInt(PORTS_OPTION_NAME, DEFAULT_PORTS_TO_TRY),
			MAX_PORTS_TO_TRY));
		IOException failure = null;
		for (int i = 0; i < tries && port + i <= 65535; i++) {
			try {
				backend.start(port + i);
				if (i > 0) {
					Msg.info(this, "GhidraMCP: port " + port + " is in use; using " + (port + i) + ".");
				}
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
		Msg.error(this, "Could not start the GhidraMCP backend on 127.0.0.1:" + port +
			(tries > 1 ? "-" + Math.min(port + tries - 1, 65535) : "") +
			". Is it in use (for example by another CodeBrowser window)? Raise \"" + PORTS_OPTION_NAME +
			"\" or pick another \"" + PORT_OPTION_NAME + "\" in Tool Options.", failure);
	}

	@Override
	public void optionsChanged(ToolOptions options, String optionName, Object oldValue,
			Object newValue) {
		if (PORT_OPTION_NAME.equals(optionName) || PORTS_OPTION_NAME.equals(optionName)) {
			startBackend();
		}
	}

	@Override
	protected void dispose() {
		tool.getOptions(OPTION_CATEGORY_NAME).removeOptionsChangeListener(this);
		if (backend != null) {
			backend.stop();
			backend = null;
		}
		super.dispose();
	}
}
