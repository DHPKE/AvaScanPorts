// Packet analyzer: the recorded packets of one device, a search over their
// headers and payload, and the selected packet decoded layer by layer.

const ROW_HEIGHT = 24;
const BYTES_PER_LINE = 16;
/** Packet list columns: title, key in a row, width in pixels (the last one takes the rest). */
const COLUMNS = [
  ["No.", "id", 70],
  ["Time", "time", 100],
  ["Source", "source", 160],
  ["Destination", "destination", 160],
  ["Protocol", "protocol", 170],
  ["Length", "length", 70],
  ["Info", "info", null],
];

let env; // { invoke, escapeHtml, view, snapshot, back }
const state = {
  device: null, // { ip, name }
  query: { text: "", scope: "all", problemsOnly: false },
  list: null, // the engine's answer to the query
  selected: null, // id of the packet shown in detail
  detail: null,
  shown: "", // what the list currently displays, to skip needless redraws
};

export function initAnalyzer(environment) {
  env = environment;
}

/** The device being analyzed, if the analyzer is open. */
export const analyzedDevice = () => state.device;

/** Starts recording `device` ({ ip, name }) and shows its packets. */
export async function openAnalyzer(device) {
  Object.assign(state, { device, list: null, selected: null, detail: null, shown: "" });
  state.query = { text: "", scope: "all", problemsOnly: false };
  await env.invoke("analyzer_focus", { ip: device.ip });
  await pollAnalyzer();
}

/** Stops recording and forgets the packets. */
export async function closeAnalyzer() {
  if (!state.device) return;
  state.device = null;
  await env.invoke("analyzer_focus", { ip: null });
}

/** Fetches the packets matching the current search. */
export async function pollAnalyzer() {
  if (!state.device) return;
  const query = state.query;
  const list = await env.invoke("analyzer_packets", { query });
  if (query === state.query) state.list = list; // drop answers to a search that has changed since
}

/** Builds the analyzer page, or refreshes it when it is already there. */
export function renderAnalyzer() {
  if (!env.view.querySelector(".analyzer")) build();
  update();
}

const $ = (id) => env.view.querySelector(`#${id}`);

function build() {
  const cols = COLUMNS.map(([, , width]) => `<col${width ? ` style="width: ${width}px"` : ""}>`).join("");
  const head = COLUMNS.map(([title]) => `<th>${title}</th>`).join("");
  env.view.innerHTML = `<div class="analyzer">
    <div class="analyzer-bar">
      <button id="an-back" class="button">‹ Back</button>
      <div class="search grow" title="Text, or bytes as hex: 0x0800, 01 00 5e, 00:1d:c1">
        <svg class="symbol" viewBox="0 0 24 24"><circle cx="10.5" cy="10.5" r="6"/><path d="m15 15 5 5"/></svg>
        <input id="an-search" type="search" placeholder="Search headers and payload: text, or hex such as 01 00 5e" spellcheck="false" autocomplete="off">
      </div>
      <select id="an-scope" class="text-field" title="Where to search">
        <option value="all">Everywhere</option><option value="headers">Headers</option><option value="payload">Payload</option>
      </select>
      <label class="check"><input id="an-problems" type="checkbox"> Problems only</label>
      <button id="an-pause" class="button">Pause</button>
      <button id="an-clear" class="button">Clear</button>
    </div>
    <div id="an-status" class="footnote"></div>
    <div id="an-list" class="analyzer-list">
      <table class="table"><colgroup>${cols}</colgroup><thead><tr>${head}</tr></thead><tbody id="an-rows"></tbody></table>
      <div id="an-empty" class="analyzer-empty footnote"></div>
    </div>
    <div id="an-detail" class="analyzer-detail" hidden>
      <div id="an-layers" class="analyzer-layers"></div>
      <div id="an-hex" class="analyzer-hex"></div>
    </div>
  </div>`;
  state.shown = "";
  wire();
}

function wire() {
  const search = async () => {
    state.query = { text: $("an-search").value, scope: $("an-scope").value, problemsOnly: $("an-problems").checked };
    await pollAnalyzer();
    update();
    showDetail(); // the highlighted matches follow the search
  };
  $("an-search").addEventListener("input", search);
  $("an-scope").addEventListener("change", search);
  $("an-problems").addEventListener("change", search);
  $("an-back").addEventListener("click", () => env.back());

  $("an-pause").addEventListener("click", async () => {
    await env.invoke("analyzer_pause", { paused: !state.list?.paused });
    await search();
  });
  $("an-clear").addEventListener("click", async () => {
    await env.invoke("analyzer_clear");
    select(null);
    await search();
  });

  $("an-rows").addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-id]");
    if (row) select(Number(row.dataset.id));
  });

  // Pointing at a header lights up its bytes in the hex view.
  $("an-layers").addEventListener("mouseover", (e) => light(e.target.closest("[data-start]")));
  $("an-layers").addEventListener("mouseleave", () => light(null));
}

async function select(id) {
  state.selected = id;
  state.detail = id === null ? null : await env.invoke("analyzer_packet", { id });
  state.shown = "";
  update();
  showDetail();
}

// ---------- Packet list ----------

function update() {
  const list = state.list;
  if (!list) return;
  const pause = $("an-pause");
  pause.textContent = list.paused ? "Resume" : "Pause";
  pause.classList.toggle("primary", list.paused);
  $("an-status").textContent = statusLine(list);
  $("an-empty").textContent = list.rows.length ? "" : emptyHint(list);

  // Redraw only when the rows or the selection changed.
  const shown = [list.rows[0]?.id, list.rows.at(-1)?.id, list.rows.length, state.selected].join();
  if (shown === state.shown) return;
  state.shown = shown;

  const box = $("an-list");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < ROW_HEIGHT;
  // Keep the row at the top of the window in place while older rows drop out above it.
  const anchor = box.querySelectorAll("tr[data-id]")[Math.floor(box.scrollTop / ROW_HEIGHT)];
  const offset = anchor ? anchor.offsetTop - box.scrollTop : 0;

  $("an-rows").innerHTML = list.rows.map(rowHtml).join("");
  const kept = anchor && box.querySelector(`tr[data-id="${anchor.dataset.id}"]`);
  if (atBottom) box.scrollTop = box.scrollHeight;
  else if (kept) box.scrollTop = kept.offsetTop - offset;
}

function rowHtml(row) {
  const { escapeHtml } = env;
  const classes = [row.problems.length && "problem", row.id === state.selected && "selected"].filter(Boolean).join(" ");
  const cells = COLUMNS.map(([, key]) => {
    const value = key === "time" ? row.time.toFixed(6) : String(row[key]);
    const text = key === "info" && row.problems.length ? `${row.problems.join(" · ")} — ${value}` : value;
    const mono = key !== "protocol" && key !== "info" ? ' class="mono"' : "";
    return `<td${mono} title="${escapeHtml(text)}">${escapeHtml(text)}</td>`;
  }).join("");
  return `<tr class="${classes}" data-id="${row.id}">${cells}</tr>`;
}

function statusLine(list) {
  const count = (n, noun) => `${n.toLocaleString()} ${noun}${n === 1 ? "" : "s"}`;
  const parts = [`${count(list.recorded, "packet")} recorded`, `${list.problems.toLocaleString()} with problems`];
  const searching = state.query.text.trim() || state.query.problemsOnly;
  if (searching) parts.push(`${list.matched.toLocaleString()} ${list.matched === 1 ? "match" : "matches"}`);
  if (list.rows.length < list.matched) parts.push(`showing the newest ${list.rows.length.toLocaleString()}`);
  if (list.dropped) parts.push(`${count(list.dropped, "older packet")} dropped`);
  if (list.paused) parts.push("paused");
  return parts.join(" · ");
}

function emptyHint(list) {
  if (list.recorded) return "No packet matches the search.";
  const snapshot = env.snapshot();
  const capture = snapshot?.captureStatus ?? "";
  if (!snapshot?.scanning) return "Start a scan to record this device's packets.";
  if (!capture.startsWith("Capturing")) return `Packet capture is not running: ${capture}`;
  return `Waiting for packets to or from ${state.device.ip}. Broadcast, multicast and traffic with this computer always show up; ` +
    "to see everything the device sends, connect this computer to a mirror port of the switch.";
}

// ---------- Packet detail ----------

function showDetail() {
  const box = $("an-detail");
  if (!box) return;
  const detail = state.detail;
  box.hidden = state.selected === null;
  if (state.selected === null) return;
  if (!detail) {
    $("an-layers").innerHTML = `<p class="footnote">This packet is no longer kept: newer packets took its place.</p>`;
    $("an-hex").innerHTML = "";
    return;
  }
  const bytes = detail.bytes.match(/../g)?.map((pair) => parseInt(pair, 16)) ?? [];
  $("an-layers").innerHTML = layersHtml(detail, bytes.length);
  $("an-hex").innerHTML = hexHtml(bytes, detail.payload, matches(bytes, detail.payload));
}

function layersHtml(detail, length) {
  const { escapeHtml } = env;
  const problems = detail.row.problems.map((p) => `<div class="analyzer-problem">${escapeHtml(p)}</div>`).join("");
  const cut = detail.row.length > length ? ` (${length} of ${detail.row.length} bytes captured)` : "";
  const section = (title, start, end, fields) => `<details open data-start="${start}" data-end="${end}">
      <summary>${escapeHtml(title)}<span class="footnote">bytes ${start}–${Math.max(start, end - 1)}</span></summary>
      <dl>${fields.map((f) => `<dt>${escapeHtml(f.name)}</dt><dd>${escapeHtml(f.value)}</dd>`).join("")}</dl>
    </details>`;
  const layers = detail.layers.map((l) => section(l.title, l.start, l.end, l.fields)).join("");
  const payload = length > detail.payload
    ? section("Payload", detail.payload, length, [{ name: "Size", value: `${length - detail.payload} bytes${cut}` }])
    : "";
  return problems + layers + payload;
}

/** The hex view: offset, sixteen bytes as hex, and the same bytes as text. */
function hexHtml(bytes, payload, hits) {
  const lines = [];
  for (let at = 0; at < bytes.length; at += BYTES_PER_LINE) {
    const line = bytes.slice(at, at + BYTES_PER_LINE);
    const span = (i, text) => {
      const classes = [at + i >= payload ? "payload" : "header", hits.has(at + i) && "hit"].filter(Boolean).join(" ");
      return `<span class="${classes}" data-at="${at + i}">${text}</span>`;
    };
    const hex = line.map((b, i) => span(i, b.toString(16).padStart(2, "0"))).join(" ");
    const text = line.map((b, i) => span(i, b >= 0x20 && b < 0x7f ? env.escapeHtml(String.fromCharCode(b)) : "·")).join("");
    const padding = " ".repeat((BYTES_PER_LINE - line.length) * 3);
    lines.push(`<span class="offset">${at.toString(16).padStart(4, "0")}</span>  ${hex}${padding}  ${text}`);
  }
  return lines.join("\n");
}

/** Positions of the bytes the search matches, within the part of the packet it looks at. */
function matches(bytes, payload) {
  const text = state.query.text.trim().toLowerCase();
  const hits = new Set();
  if (!text) return hits;
  const [from, to] = { all: [0, bytes.length], headers: [0, payload], payload: [payload, bytes.length] }[state.query.scope];
  const lower = (b) => (b >= 0x41 && b <= 0x5a ? b + 0x20 : b);
  const mark = (needle, fold) => {
    for (let at = from; at + needle.length <= to; at++) {
      if (needle.every((b, i) => fold(bytes[at + i]) === b)) needle.forEach((_, i) => hits.add(at + i));
    }
  };
  mark([...new TextEncoder().encode(text)], lower);
  const hex = hexBytes(text);
  if (hex) mark(hex, (b) => b);
  return hits;
}

/** Bytes written as hex: with a 0x prefix, or as pairs separated by spaces, colons or dashes. */
function hexBytes(text) {
  const prefixed = text.startsWith("0x");
  const digits = prefixed ? text.slice(2) : text;
  const pairs = /[ :-]/.test(digits) ? digits.split(/[ :-]/).filter(Boolean) : prefixed ? digits.match(/../g) ?? [] : [];
  const valid = pairs.length && pairs.join("").length === digits.replace(/[ :-]/g, "").length && pairs.every((p) => /^[0-9a-f]{2}$/.test(p));
  return valid ? pairs.map((p) => parseInt(p, 16)) : null;
}

function light(layer) {
  const [start, end] = layer ? [Number(layer.dataset.start), Number(layer.dataset.end)] : [0, 0];
  for (const span of $("an-hex").querySelectorAll("[data-at]")) {
    const at = Number(span.dataset.at);
    span.classList.toggle("lit", at >= start && at < end);
  }
}
