/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

const lazy = {};

ChromeUtils.defineESModuleGetters(lazy, {
  BrowserUtils: "resource://gre/modules/BrowserUtils.sys.mjs",
  BrowserWindowTracker: "resource:///modules/BrowserWindowTracker.sys.mjs",
});

ChromeUtils.defineLazyGetter(
  lazy,
  "l10n",
  () => new Localization(["branding/brand.ftl", "preview/agentConnect.ftl"])
);

ChromeUtils.defineLazyGetter(lazy, "logConsole", () =>
  console.createInstance({
    prefix: "AgentConnect",
    logModule: "AgentConnect",
    maxLogLevel: "Warn",
  })
);

/**
 * Handles `--agent-connect <pipe>`, which a local agent passes when it wants
 * to talk to the browser over a pipe it owns. This arrives either on the
 * initial launch or, when the browser is already running, forwarded to the
 * running instance by the remote service.
 */
export class AgentConnectCommandLineHandler {
  QueryInterface = ChromeUtils.generateQI(["nsICommandLineHandler"]);

  handle(cmdLine) {
    let pipeName;
    try {
      pipeName = cmdLine.handleFlagWithParam("agent-connect", false);
    } catch (e) {
      lazy.logConsole.error("--agent-connect requires a pipe name");
      return;
    }
    if (!pipeName) {
      return;
    }

    // An already-running browser shouldn't open a window just for this, but a
    // fresh launch (or one with no window left) needs one to host the prompt.
    if (
      cmdLine.state != Ci.nsICommandLine.STATE_INITIAL_LAUNCH &&
      lazy.BrowserWindowTracker.getTopWindow()
    ) {
      cmdLine.preventDefault = true;
    }

    connectToAgent(pipeName).catch(e => lazy.logConsole.error(e));
  }

  get helpInfo() {
    return "  --agent-connect <pipe> Connect to a local agent listening on <pipe>.\n";
  }
}

async function getBrowserWindow() {
  let win = lazy.BrowserWindowTracker.getTopWindow();
  if (!win) {
    ({ subject: win } = await lazy.BrowserUtils.promiseObserved(
      "browser-delayed-startup-finished"
    ));
  } else {
    await win.delayedStartupPromise;
  }
  return win;
}

async function connectToAgent(pipeName) {
  let connector = Cc["@mozilla.org/browser/agent-connector;1"].getService(
    Ci.nsIAgentConnector
  );
  let connection = await connector.connect(pipeName);
  try {
    let win = await getBrowserWindow();
    if (!(await askUser(win, connection))) {
      return;
    }
    let message = await connection.readMessage();
    await showMessage(win, connection, message);
  } finally {
    connection.close();
  }
}

async function askUser(win, connection) {
  let unknown = await lazy.l10n.formatValue("agent-connect-unknown-value");
  let status = await lazy.l10n.formatValue(
    `agent-connect-signature-${connection.signatureStatus}`,
    { detail: connection.signatureDetail || unknown }
  );
  let [title, text, allow, deny] = await lazy.l10n.formatValues([
    { id: "agent-connect-request-title" },
    {
      id: "agent-connect-request-text",
      args: {
        program: connection.peerBinaryPath || unknown,
        pid: String(connection.peerProcessId),
        signer: connection.signerName || unknown,
        organization: connection.signerOrganization || unknown,
        status,
      },
    },
    { id: "agent-connect-request-allow" },
    { id: "agent-connect-request-deny" },
  ]);

  let ps = Services.prompt;
  let flags =
    ps.BUTTON_POS_0 * ps.BUTTON_TITLE_IS_STRING +
    ps.BUTTON_POS_1 * ps.BUTTON_TITLE_IS_STRING +
    ps.BUTTON_POS_1_DEFAULT +
    ps.BUTTON_DELAY_ENABLE;

  win.focus();
  let result = await ps.asyncConfirmEx(
    win.browsingContext,
    ps.MODAL_TYPE_WINDOW,
    title,
    text,
    flags,
    allow,
    deny,
    null,
    null,
    false
  );
  return result.get("buttonNumClicked") == 0;
}

async function showMessage(win, connection, message) {
  let [title, text] = await lazy.l10n.formatValues([
    { id: "agent-connect-message-title" },
    {
      id: "agent-connect-message-text",
      args: {
        program: connection.peerBinaryPath,
        message,
      },
    },
  ]);
  win.focus();
  await Services.prompt.asyncAlert(
    win.browsingContext,
    Services.prompt.MODAL_TYPE_WINDOW,
    title,
    text
  );
}
