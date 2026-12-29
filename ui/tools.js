// Tools pages: test servers and clients, each with its settings, a log of
// what was received and sent, and a bar to send data. Clients with a command
// form (clients.js) or a panel of their own (opcua.js, ntp.js) offer those instead.

import { FORMS, wireForm } from "./clients.js";
import { count, escapeHtml, patch } from "./dom.js";
import { initNtp, ntpPanel, updateNtp, wireNtp } from "./ntp.js";
import { initOpcua, opcuaPanel, wireOpcua, updateOpcua } from "./opcua.js";
import { canPreview, openPreview } from "./player.js";
import { ICONS } from "./sections.js";

const MAX_LOG = 5000;

/** Checks a stream: plays it without showing it. */
const streamCheck = (protocol, address, note, login) => ({
  title: `${protocol} Check`, protocol, setting: "address", address, login,
  hint: `Plays a stream without showing it, and logs its tracks, bit rate and lost packets until stopped. ${note}`,
});
const LOGIN = ["username", "password"];
/** OMT sources announce themselves, so only the other streams can be saved. */
const canSave = ({ protocol }) => protocol && protocol !== "OMT";

/** Sends the moving test image of a protocol. */
const testImage = (protocol, port, use) => ({
  title: `${protocol} Test Image`, port,
  hint: `Sends a moving test image with the name of the protocol, 1280x720 at 25 frames per second in H.264, without sound. ${use}`,
});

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
  "rtsp-client": streamCheck("RTSP", "rtsp://192.168.1.50/stream1", "The login is optional.", LOGIN),
  "rtmp-client": streamCheck("RTMP", "rtmp://192.168.1.50/live", "Takes the address of the server and the stream key apart, or both in one address with the key left empty. The key is not stored.", ["streamKey"]),
  "hls-client": streamCheck("HLS", "http://192.168.1.50/stream1/index.m3u8", "Takes the address of the playlist. The login is optional.", LOGIN),
  "srt-client": streamCheck("SRT", "srt://192.168.1.50:8890", "Calls a listener; the stream ID is optional, and encrypted streams cannot be checked.", ["streamId"]),
  "webrtc-client": {
    ...streamCheck("WebRTC", "http://192.168.1.50:8889/stream1/whep", "", LOGIN),
    hint: "Asks a WHEP server for a stream, and logs its tracks and whether the path of the media is open. The media itself is encrypted for a player and not checked. The login is optional.",
  },
  "mpeg-ts-client": streamCheck("MPEG-TS", "udp://239.1.1.1:5000", "Joins a multicast group, or receives what is sent to this computer (udp://@:5000). Use rtp:// or udp://; both take streams with and without RTP."),
  "omt-client": streamCheck("OMT", "omt://192.168.1.50:6400", "Takes the IP address and port listed under Streams; the first source of a computer uses port 6400."),
  "rtsp-server": testImage("RTSP", 8554, "Open rtsp://<this computer>:<port>/test in a player such as VLC."),
  "rtmp-server": testImage("RTMP", 1935, "Open rtmp://<this computer>:<port>/live/test in a player such as VLC. Players connect here; it does not publish to other servers."),
  "hls-server": testImage("HLS", 8888, "Open http://<this computer>:<port>/test.m3u8 in Safari or a player such as VLC."),
  "srt-server": testImage("SRT", 8890, "Listens for callers: open srt://<this computer>:<port> in a player, or enter it as an SRT caller in a receiver."),
  "webrtc-server": testImage("WebRTC", 8889, "Open http://<this computer>:<port>/ in a browser, or add /whep for a WHEP player."),
  "mpeg-ts-server": {
    ...testImage("MPEG-TS", undefined, "Goes to a multicast group in this network or to one receiver, in plain UDP (udp://) or RTP (rtp://)."),
    setting: "address", address: "udp://239.1.1.1:5000", host: "udp://239.1.1.1:5000",
  },
  "ntp-client": {
    title: "NTP Client", port: 123, setting: "servers",
    hint: "Finds the NTP servers on the networks of the computer running AvaScan and shows their time. Add servers elsewhere by name or address, separated by commas. Offset is how far a server's clock is ahead of that computer's.",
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
    title: "OPC UA Client", port: 4840, setting: "host",
    hint: "Connects without security as an anonymous user; the host may also be a full opc.tcp:// address. Open objects in the tree and edit writable values in place (Enter writes, Esc cancels), or choose a variable below to read, write or subscribe to.",
  },
};

/** What some clients show between their settings and the log. */
const PANELS = {
  "opcua-client": { html: opcuaPanel, wire: wireOpcua, update: updateOpcua },
  "ntp-client": { html: ntpPanel, wire: wireNtp, update: updateNtp },
};

const LOGIN_FIELDS = {
  username: (value) => `<label>User <input id="tool-username" class="text-field" value="${value}" spellcheck="false" autocomplete="off"></label>`,
  password: () => `<label>Password <input id="tool-password" class="text-field" type="password" autocomplete="off"></label>`,
  streamKey: () => `<label>Stream Key <input id="tool-stream-key" class="text-field" type="password" autocomplete="off"></label>`,
  streamId: () => `<label>Stream ID <input id="tool-stream-key" class="text-field" placeholder="Optional: read:stream1" spellcheck="false" autocomplete="off"></label>`,
};

/** The protocols a stream can be checked for, as the choice in front of the address. */
function protocolChoice(kind) {
  const checks = Object.entries(TOOLS).filter(([, tool]) => tool.protocol);
  const options = checks.map(([id, { protocol }]) => `<option value="${id}"${id === kind ? " selected" : ""}>${protocol}</option>`);
  return `<label>Protocol <select data-choice="protocol" class="text-field">${options.join("")}</select></label>`;
}

const DIRECTIONS = { in: "Received", out: "Sent", info: "Note", error: "Error" };
const ENDINGS = { lf: "\n", crlf: "\r\n", cr: "\r" };

let env; // { invoke, attempt, refresh, save, view, deviceName, openCheck, saveStream }
let log = [];
/** What was typed on each page and not started yet: kind -> { field id: value }. Never passwords. */
const drafts = new Map();
let lastSeq = 0;
let running = new Map(); // kind -> status

export function initTools(environment) {
  env = environment;
  initOpcua(environment);
  initNtp(environment);
}

/** Fetches the running tools and new log lines. */
export async function pollTools() {
  const update = await env.invoke("tools", { since: lastSeq });
  running = new Map(update.running.map((s) => [s.kind, s]));
  const fresh = update.log.filter((e) => e.seq > lastSeq); // polls may overlap
  if (!fresh.length) return;
  log = [...log, ...fresh].slice(-MAX_LOG);
  lastSeq = fresh.at(-1).seq;
}

export const isRunning = (kind) => running.has(kind);

function settings(kind) {
  const saved = JSON.parse(localStorage.getItem(`avascan.tool.${kind}`) ?? "{}");
  return { port: TOOLS[kind].port, host: TOOLS[kind].host ?? "", folder: "", username: "", ...saved };
}

/** Keeps the settings for next time, except the password, also when it is part of an address, and the stream key. */
function saveSettings(kind, { password, streamKey, ...values }) {
  const host = values.host.replace(/(:\/\/[^/@:]*):[^/@]*@/, "$1@");
  localStorage.setItem(`avascan.tool.${kind}`, JSON.stringify({ ...values, host }));
}

/** Fills in the address of a device before the page of a client opens. */
export function prefillTool(kind, host) {
  if (!isRunning(kind)) drafts.set(kind, { ...drafts.get(kind), "tool-host": host });
}

/** Opens the check of a stream with its address, in place of a check that still runs. */
export async function checkStream({ kind, address }) {
  if (isRunning(kind)) {
    await env.invoke("tool_stop", { kind });
    running.delete(kind);
  }
  // A login or key typed for another stream does not belong to this one.
  drafts.set(kind, { "tool-host": address, "tool-username": "", "tool-stream-key": "" });
  env.openCheck(kind);
}

/** Keeps what is typed on a page, and puts it back. */
function keepDraft(kind, page) {
  const fields = [...page.querySelectorAll("input[id], select[id]")].filter((f) => f.type !== "password" && !f.closest(".node-tree, #node-form"));
  const value = (field) => (field.type === "checkbox" ? "checked" : "value");
  const draft = drafts.get(kind) ?? {};
  for (const field of fields) if (field.id in draft) field[value(field)] = draft[field.id];
  page.querySelector("form:not(#node-form)")?.dispatchEvent(new Event("change")); // the fields it shows depend on its choices
  page.addEventListener("input", (e) => {
    if (fields.includes(e.target)) drafts.set(kind, { ...drafts.get(kind), [e.target.id]: e.target[value(e.target)] });
  });
}

/** Builds the page of a tool; later updates only touch its status and log. */
export function renderTool(kind) {
  const tool = TOOLS[kind];
  const s = settings(kind);
  const picksFolders = !!window.__TAURI__; // elsewhere the folder is on the computer that runs AvaScan
  const setting = {
    host: `<label>Host <input id="tool-host" class="text-field wide" placeholder="192.168.1.10" value="${escapeHtml(s.host)}" spellcheck="false"></label>`,
    address: `<label>Address <input id="tool-host" class="text-field address" placeholder="${tool.address}" value="${escapeHtml(s.host)}" spellcheck="false"></label>`,
    servers: `<label>Servers <input id="tool-host" class="text-field address" placeholder="Optional: pool.ntp.org, 10.0.0.1" value="${escapeHtml(s.host)}" spellcheck="false"></label>`,
    folder: `<label>Folder <input id="tool-folder" class="text-field wide" placeholder="${tool.optional ? "Test page" : "/path/to/folder"}" value="${escapeHtml(s.folder)}" spellcheck="false"></label>
      ${picksFolders ? `<button id="tool-choose" class="button">Choose…</button>` : ""}`,
  }[tool.setting] ?? "";
  const login = (tool.login ?? []).map((field) => LOGIN_FIELDS[field](escapeHtml(s.username))).join("");
  const send = {
    peers: `<input id="send-target" class="text-field" list="tool-peers" placeholder="All peers" aria-label="Send to" spellcheck="false"><datalist id="tool-peers"></datalist>`,
    topic: `<input id="send-address" class="text-field" placeholder="Topic" aria-label="Topic" spellcheck="false">`,
    osc: `<input id="send-target" class="text-field" placeholder="host:port" aria-label="Send to" spellcheck="false">
      <input id="send-address" class="text-field" placeholder="/address" aria-label="OSC address" spellcheck="false">`,
  }[tool.send] ?? "";
  const placeholder = tool.example ?? (tool.send === "osc" ? "Arguments, e.g. 0.75 1 on" : "Data to send");
  const raw = tool.send === "peers" || tool.send === "topic"; // sends bytes, so offer hex and line endings
  const form = FORMS[kind];
  env.view.innerHTML = `<div class="tool" data-kind="${kind}">
    <div class="tool-bar">
      ${tool.protocol ? protocolChoice(kind) : ""}
      ${tool.port ? `<label>Port <input id="tool-port" class="text-field narrow" type="number" min="1" max="65535" value="${s.port}"></label>` : ""}
      ${setting}
      ${login}
      <button id="tool-toggle" class="button primary">Start</button>
      ${canPreview(kind) ? `<button id="tool-preview" class="button">${ICONS.play}Preview</button>` : ""}
      ${canSave(tool) ? `<button id="tool-save-stream" class="button" title="Scans check saved streams every 30 seconds">Save Stream</button>` : ""}
      <span id="tool-status" class="footnote" role="status"></span>
    </div>
    <p class="footnote tool-hint">${escapeHtml(tool.hint)}</p>
    ${form ? `<form id="send-bar" class="send-bar command-form">${form.html()}<button class="button primary">${form.button}</button></form>` : ""}
    ${PANELS[kind]?.html() ?? ""}
    <div class="log-bar">
      <span class="log-title">Log</span>
      <label class="check"><input id="log-hex" type="checkbox"> Hex</label>
      <button id="log-save" class="button">Save…</button>
      <button id="log-clear" class="button">Clear</button>
    </div>
    <div id="tool-log" class="log" role="log" aria-label="${escapeHtml(tool.title)} log" tabindex="0"></div>
    ${tool.send && !form ? `<form id="send-bar" class="send-bar">
      ${send}
      <input id="send-data" class="text-field grow" placeholder="${escapeHtml(placeholder)}" aria-label="${tool.send === "command" ? "Command" : "Data to send"}" spellcheck="false">
      ${!raw ? "" : `<select id="send-format" class="text-field" aria-label="Format">
        <option value="text">Text</option><option value="hex">Hex</option></select>
      <select id="send-ending" class="text-field" aria-label="Line ending" title="Line ending">
        <option value="">No ending</option><option value="lf">LF</option><option value="crlf">CR LF</option><option value="cr">CR</option></select>`}
      <button class="button primary">Send</button>
    </form>` : ""}
  </div>`;
  wire(kind);
  keepDraft(kind, env.view.firstElementChild);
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
    ? `Running${status.port ? ` on port ${status.port}` : ""}${status.peers.length ? ` · ${count(status.peers.length, "peer")}` : ""}`
    : "Stopped";
  for (const button of page.querySelectorAll("form .button.primary")) {
    button.disabled = !status;
    button.title = status ? "" : "Press Start first";
  }
  const peers = page.querySelector("#tool-peers");
  if (peers) patch(peers, (status?.peers ?? []).map((p) => `<option value="${escapeHtml(p)}">`).join(""));
  PANELS[kind]?.update(!!status);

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

const logTime = (at) => `${new Date(at).toLocaleTimeString([], { hour12: false })}.${String(at % 1000).padStart(3, "0")}`;
const logText = (entry, hex) => (hex && entry.hex ? entry.hex : entry.text);

function logLine(entry, hex) {
  const size = entry.bytes ? `<span class="log-size">${entry.bytes} B</span>` : "";
  return `<div class="log-line ${entry.direction}">
    <span class="log-time">${logTime(entry.at)}</span><span class="log-arrow" title="${DIRECTIONS[entry.direction]}">${ICONS[entry.direction]}</span>
    <span class="log-peer">${escapeHtml(entry.peer)}</span><span class="log-text">${escapeHtml(logText(entry, hex))}</span>${size}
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
    streamKey: $("tool-stream-key")?.value.trim() ?? "",
  });

  $("tool-toggle").addEventListener("click", () =>
    env.attempt(async () => {
      if (isRunning(kind)) {
        await env.invoke("tool_stop", { kind });
      } else {
        saveSettings(kind, values());
        await env.invoke("tool_start", { config: { kind, ...values() } });
      }
      await env.refresh();
    }),
  );

  $("tool-preview")?.addEventListener("click", () => {
    if (!values().host) return $("tool-host").focus();
    saveSettings(kind, values());
    openPreview({ kind, ...values() });
  });

  $("tool-save-stream")?.addEventListener("click", () => env.saveStream({ kind, ...values() }));

  env.view.querySelector("[data-choice=protocol]")?.addEventListener("change", (e) => {
    env.openCheck(e.target.value);
    env.view.querySelector("[data-choice=protocol]").focus();
  });

  $("tool-choose")?.addEventListener("click", () =>
    env.attempt(async () => {
      const folder = await window.__TAURI__.dialog.open({ directory: true });
      if (!folder) return;
      $("tool-folder").value = folder;
      $("tool-folder").dispatchEvent(new Event("input", { bubbles: true }));
    }),
  );

  $("log-hex").addEventListener("change", () => {
    $("tool-log").innerHTML = "";
    delete $("tool-log").dataset.shown;
    updateTool(kind);
  });

  $("log-clear").addEventListener("click", () =>
    env.attempt(async () => {
      await env.invoke("tool_clear_log", { kind });
      log = log.filter((e) => e.tool !== kind);
      $("tool-log").replaceChildren();
    }),
  );

  $("log-save").addEventListener("click", () => {
    const hex = $("log-hex").checked;
    const lines = log
      .filter((e) => e.tool === kind)
      .map((e) => [new Date(e.at).toISOString(), DIRECTIONS[e.direction], e.peer, logText(e, hex)].join("\t"));
    env.save("save_text", { name: `avascan-${kind}.txt`, text: `${lines.join("\n")}\n` });
  });

  PANELS[kind]?.wire(env.view);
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
    await env.attempt(async () => {
      await env.invoke("tool_send", { kind, message });
      setTimeout(env.refresh, 100); // the answer is often there by then
    });
  });
}
