// Tools pages: test servers and clients, each with its settings, a log of
// what was received and sent, and a bar to send data. Clients with a command
// form (clients.js) or the OPC UA node tree (opcua.js) offer those instead.

import { FORMS, wireForm } from "./clients.js";
import { initOpcua, opcuaPanel, wireOpcua, updateOpcua } from "./opcua.js";

const MAX_LOG = 5000;

/** Every tool: default port (none when the address has it), extra setting, login fields, how it sends, and a short explanation. */
export const TOOLS = {
  "tcp-server": { title: "TCP Server", port: 5000, send: "peers", hint: "Accepts TCP connections and logs what each client sends." },
  "udp-server": { title: "UDP Server", port: 5001, send: "peers", hint: "Logs datagrams; replies go to every sender seen, or to the ip:port you enter." },
  "websocket-server": { title: "WebSocket Server", port: 8081, send: "peers", hint: "Accepts WebSocket connections on ws://<this computer>:<port>/." },
  "mqtt-broker": { title: "MQTT Broker", port: 1883, send: "topic", hint: "MQTT 3.1.1 broker: logs every publish; send publishes to a topic." },
  "http-server": { title: "HTTP Server", port: 8080, setting: "folder", optional: true, hint: "Serves the chosen folder (or a test page) and logs every request with its body." },
  "iperf3-server": { title: "iPerf3 Server", port: 5201, hint: "Run iperf3 -c <this computer> (add -R for download, -P 4 for parallel streams). TCP only." },
  "tftp-server": { title: "TFTP Server", port: 69, setting: "folder", hint: "Devices read and upload files in the chosen folder. Existing files are not overwritten." },
  "ntp-server": { title: "NTP Server", port: 123, hint: "Answers time requests from this computer's clock." },
  osc: { title: "OSC", port: 8000, send: "osc", hint: "Logs OSC messages arriving on the port; sends messages to any host:port." },
  syslog: { title: "Syslog", port: 514, hint: "Receives syslog messages from switches and devices." },
  "snmp-traps": { title: "SNMP Traps", port: 162, hint: "Receives SNMP v1 and v2c traps." },
  "modbus-server": {
    title: "Modbus TCP Server", port: 502, send: "command", example: "read hr 0 10 · write hr 0 1234 · write coil 0 on",
    hint: "Holds coils, discrete inputs (di), input registers (ir) and holding registers (hr) at addresses 0–65535. Commands change its own values.",
  },
  "opcua-server": {
    title: "OPC UA Server", port: 4840, send: "command", example: "read · write Level 0.5",
    hint: "Serves opc.tcp://<this computer>:<port>/ without security. Its variables are under Objects/AvaScan; Counter counts seconds.",
  },
  "tcp-client": { title: "TCP Client", port: 23, setting: "host", send: "peers", hint: "Connects to a TCP port, such as a device's control port." },
  "udp-client": { title: "UDP Client", port: 7000, setting: "host", send: "peers", hint: "Sends datagrams to a host and logs its replies." },
  "websocket-client": { title: "WebSocket Client", port: 80, setting: "host", send: "peers", hint: "Connects to ws://host:port/path (enter host/path)." },
  "http-client": {
    title: "HTTP Client", port: 80, setting: "host", login: ["username", "password"], send: "form",
    hint: "Sends requests to a device's web API and shows the answers, without following redirects. HTTP only, no HTTPS; the login is optional (basic authentication).",
  },
  "mqtt-client": {
    title: "MQTT Client", port: 1883, setting: "host", login: ["username", "password"], send: "form",
    hint: "Connects to an MQTT 3.1.1 broker; the login is optional. Subscribe to # to see every topic the broker lets you read.",
  },
  "pjlink-client": {
    title: "PJLink Client", port: 4352, setting: "host", login: ["password"], send: "form",
    hint: "Controls projectors and displays that speak PJLink. Leave the password empty unless the projector asks for one.",
  },
  "stream-client": {
    title: "Stream Check", setting: "address", login: ["username", "password"],
    hint: "Plays a stream without showing it: logs its tracks, bit rate and lost packets until stopped. Takes rtsp://, rtmp:// and srt:// addresses, HLS playlists (.m3u8) and WebRTC over WHEP (…/whep; checks the connection, not the media).",
  },
  "iperf3-client": {
    title: "iPerf3 Client", port: 5201, setting: "host", send: "form",
    hint: "Tests throughput against any iperf3 server. Start connects to the server, Run Test runs one test; UDP tests show jitter and loss, at the chosen rate per stream.",
  },
  "modbus-client": {
    title: "Modbus TCP Client", port: 502, setting: "host", send: "form",
    hint: "Reads and writes coils and registers. Values may be one number or a list such as [1, 2, 3]; registers take -32768–65535 or 0x hex. The unit id reaches a device behind a gateway.",
  },
  "opcua-client": {
    title: "OPC UA Client", port: 4840, setting: "host", tree: true,
    hint: "Connects without security as an anonymous user; the host may also be a full opc.tcp:// address. Open objects in the tree and edit writable values in place (Enter writes, Esc cancels), or choose a variable below to read, write or subscribe to.",
  },
};

const LOGIN_FIELDS = {
  username: (value) => `<label>User <input id="tool-username" class="text-field" value="${value}" spellcheck="false" autocomplete="off"></label>`,
  password: () => `<label>Password <input id="tool-password" class="text-field" type="password" autocomplete="off"></label>`,
};

const ARROWS = { in: "←", out: "→", info: "•", error: "!" };
const ENDINGS = { lf: "\n", crlf: "\r\n", cr: "\r" };

let env; // { invoke, escapeHtml, toast, view }
const log = [];
let lastSeq = 0;
let running = new Map(); // kind -> status

export function initTools(environment) {
  env = environment;
  initOpcua(environment);
}

/** Fetches the running tools and new log lines. */
export async function pollTools() {
  const update = await env.invoke("tools", { since: lastSeq });
  running = new Map(update.running.map((s) => [s.kind, s]));
  if (update.log.length) {
    log.push(...update.log);
    lastSeq = update.log.at(-1).seq;
    log.splice(0, Math.max(0, log.length - MAX_LOG));
  }
}

export const isRunning = (kind) => running.has(kind);

function settings(kind) {
  const saved = JSON.parse(localStorage.getItem(`avascan.tool.${kind}`) ?? "{}");
  return { port: TOOLS[kind].port, host: "", folder: "", username: "", ...saved };
}

/** Keeps the settings for next time, except the password, also when it is part of an address. */
function saveSettings(kind, { password, ...values }) {
  const host = values.host.replace(/(:\/\/[^/@:]*):[^/@]*@/, "$1@");
  localStorage.setItem(`avascan.tool.${kind}`, JSON.stringify({ ...values, host }));
}

/** Builds the page of a tool; later updates only touch its status and log. */
export function renderTool(kind) {
  const tool = TOOLS[kind];
  const { escapeHtml } = env;
  const s = settings(kind);
  const setting = {
    host: `<label>Host <input id="tool-host" class="text-field wide" placeholder="192.168.1.10" value="${escapeHtml(s.host)}" spellcheck="false"></label>`,
    address: `<label>Address <input id="tool-host" class="text-field address" placeholder="rtsp://192.168.1.50/stream1" value="${escapeHtml(s.host)}" spellcheck="false"></label>`,
    folder: `<label>Folder <input id="tool-folder" class="text-field wide" placeholder="${tool.optional ? "Test page" : "Choose a folder"}" value="${escapeHtml(s.folder)}" spellcheck="false"></label>
      <button id="tool-choose" class="button">Choose…</button>`,
  }[tool.setting] ?? "";
  const login = (tool.login ?? []).map((field) => LOGIN_FIELDS[field](escapeHtml(s.username))).join("");
  const send = {
    peers: `<input id="send-target" class="text-field" list="tool-peers" placeholder="All peers" spellcheck="false"><datalist id="tool-peers"></datalist>`,
    topic: `<input id="send-address" class="text-field" placeholder="Topic" spellcheck="false">`,
    osc: `<input id="send-target" class="text-field" placeholder="host:port" spellcheck="false">
      <input id="send-address" class="text-field" placeholder="/address" spellcheck="false">`,
  }[tool.send] ?? "";
  const placeholder = tool.example ?? (tool.send === "osc" ? "Arguments, e.g. 0.75 1 on" : "Data to send");
  const raw = tool.send === "peers" || tool.send === "topic"; // sends bytes, so offer hex and line endings
  const form = FORMS[kind];
  env.view.innerHTML = `<div class="tool" data-kind="${kind}">
    <div class="tool-bar">
      ${tool.port ? `<label>Port <input id="tool-port" class="text-field narrow" type="number" min="1" max="65535" value="${s.port}"></label>` : ""}
      ${setting}
      ${login}
      <button id="tool-toggle" class="button primary">Start</button>
      <span id="tool-status" class="footnote"></span>
    </div>
    <p class="footnote tool-hint">${escapeHtml(tool.hint)}</p>
    ${form ? `<form id="send-bar" class="send-bar command-form">${form.html()}<button class="button primary">${form.button}</button></form>` : ""}
    ${tool.tree ? opcuaPanel() : ""}
    <div class="log-bar">
      <span class="log-title">Log</span>
      <label class="check"><input id="log-hex" type="checkbox"> Hex</label>
      <button id="log-clear" class="button">Clear</button>
    </div>
    <div id="tool-log" class="log"></div>
    ${tool.send && !form ? `<form id="send-bar" class="send-bar">
      ${send}
      <input id="send-data" class="text-field grow" placeholder="${escapeHtml(placeholder)}" spellcheck="false">
      ${!raw ? "" : `<select id="send-format" class="text-field narrow">
        <option value="text">Text</option><option value="hex">Hex</option></select>
      <select id="send-ending" class="text-field narrow" title="Line ending">
        <option value="">No ending</option><option value="lf">LF</option><option value="crlf">CR LF</option><option value="cr">CR</option></select>`}
      <button class="button primary">Send</button>
    </form>` : ""}
  </div>`;
  wire(kind);
  updateTool(kind);
}

/** Refreshes the status line and appends the log lines not shown yet. */
export function updateTool(kind) {
  const page = env.view.querySelector(`.tool[data-kind="${kind}"]`);
  if (!page) return;
  const status = running.get(kind);
  const toggle = page.querySelector("#tool-toggle");
  toggle.textContent = status ? "Stop" : "Start";
  toggle.classList.toggle("primary", !status);
  toggle.classList.toggle("destructive", !!status);
  page.querySelectorAll(".tool-bar input").forEach((input) => (input.disabled = !!status));
  page.querySelector("#tool-status").textContent = status
    ? `Running${status.port ? ` on port ${status.port}` : ""}${status.peers.length ? ` · ${status.peers.length} peer${status.peers.length > 1 ? "s" : ""}` : ""}`
    : "Stopped";
  const peers = page.querySelector("#tool-peers");
  if (peers) peers.innerHTML = (status?.peers ?? []).map((p) => `<option value="${env.escapeHtml(p)}">`).join("");
  if (TOOLS[kind].tree) updateOpcua(!!status);

  const box = page.querySelector("#tool-log");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  const hex = page.querySelector("#log-hex").checked;
  const shown = Number(box.dataset.shown ?? 0);
  const fresh = log.filter((e) => e.seq > shown && e.tool === kind);
  box.dataset.shown = lastSeq;
  box.insertAdjacentHTML("beforeend", fresh.map((e) => logLine(e, hex)).join(""));
  while (box.childElementCount > MAX_LOG) box.firstElementChild.remove();
  if (atBottom) box.scrollTop = box.scrollHeight;
}

function logLine(entry, hex) {
  const { escapeHtml } = env;
  const time = new Date(entry.at).toLocaleTimeString([], { hour12: false }) + `.${String(entry.at % 1000).padStart(3, "0")}`;
  const text = hex && entry.hex ? entry.hex : entry.text;
  const size = entry.bytes ? `<span class="log-size">${entry.bytes} B</span>` : "";
  return `<div class="log-line ${entry.direction}">
    <span class="log-time">${time}</span><span class="log-arrow">${ARROWS[entry.direction]}</span>
    <span class="log-peer">${escapeHtml(entry.peer)}</span><span class="log-text">${escapeHtml(text)}</span>${size}
  </div>`;
}

function wire(kind) {
  const $ = (id) => env.view.querySelector(`#${id}`);
  const values = () => ({
    port: Number($("tool-port")?.value ?? 0),
    host: $("tool-host")?.value.trim() ?? "",
    folder: $("tool-folder")?.value.trim() ?? "",
    username: $("tool-username")?.value.trim() ?? "",
    password: $("tool-password")?.value ?? "",
  });

  $("tool-toggle").addEventListener("click", async () => {
    try {
      if (isRunning(kind)) {
        await env.invoke("tool_stop", { kind });
      } else {
        saveSettings(kind, values());
        await env.invoke("tool_start", { config: { kind, ...values() } });
      }
      await pollTools();
      updateTool(kind);
    } catch (err) {
      env.toast(String(err));
    }
  });

  $("tool-choose")?.addEventListener("click", async () => {
    const dialog = window.__TAURI__?.dialog;
    const folder = dialog ? await dialog.open({ directory: true }) : prompt("Folder on the AvaScan device");
    if (folder) $("tool-folder").value = folder;
  });

  $("log-hex").addEventListener("change", () => {
    $("tool-log").innerHTML = "";
    delete $("tool-log").dataset.shown;
    updateTool(kind);
  });

  $("log-clear").addEventListener("click", async () => {
    await env.invoke("tool_clear_log");
    log.length = 0;
    $("tool-log").innerHTML = "";
  });

  if (TOOLS[kind].tree) wireOpcua(env.view);
  const form = FORMS[kind];
  const saveForm = form && wireForm(kind, $("send-bar"), $);

  $("send-bar")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const hex = $("send-format")?.value === "hex";
    const ending = hex ? "" : (ENDINGS[$("send-ending")?.value] ?? "");
    saveForm?.();
    const message = {
      target: $("send-target")?.value.trim() ?? "",
      address: $("send-address")?.value.trim() ?? "",
      data: form ? form.command($) : $("send-data").value + ending,
      hex,
    };
    try {
      await env.invoke("tool_send", { kind, message });
      setTimeout(async () => {
        await pollTools();
        updateTool(kind);
      }, 100);
    } catch (err) {
      env.toast(String(err));
    }
  });
}
