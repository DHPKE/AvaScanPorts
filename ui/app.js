// AvaScan front end: polls the Rust engine for snapshots and renders them.

import { HINTS, ICONS, PROTOCOL_PAGES, SECTIONS, STREAMS_HINT, VENDOR_ICONS, cell, isProtocol, keywordsOf, protocolTool, previewOf, sectionOfCheck, streamOf } from "./sections.js";
import { copyText, count, escapeHtml, patch } from "./dom.js";
import { describeRows, drawTable, linesOf, matchingRows, revealLine, toCsv } from "./table.js";
import { deviceOf, drawInspector, rowText } from "./inspector.js";
import { captureProblem, drawOverview, problems } from "./overview.js";
import { TOOLS, checkStream, initTools, pollTools, renderTool, updateTool, isRunning, prefillTool } from "./tools.js";
import { initAnalyzer, openAnalyzer, closeAnalyzer, pollAnalyzer, renderAnalyzer, analyzedDevice } from "./analyzer.js";
import { initDhcp, showDhcpPage, updateDhcp } from "./dhcp.js";
import { initPlayer, openPreview } from "./player.js";
import { initApps, loadApps, openLink } from "./apps.js";
import { initUpdate } from "./update.js";

const POLL_MS = 1000;
const TOAST_MS = 5000;
const UNDO_MS = 10000;
const OPTIONS_KEY = "avascan.scan";
// The desktop app, the web edition (avascan-web marks the page it serves), or sample data.
const invoke =
  window.__TAURI__?.core.invoke ??
  (document.querySelector('meta[name="avascan-backend"][content="web"]')
    ? (await import("./web.js")).invoke
    : (await import("./preview.js")).invoke);

const $ = (id) => document.getElementById(id);
const ui = {
  window: $("window"),
  nav: $("nav"),
  navSearch: $("nav-search"),
  navToggle: $("nav-toggle"),
  view: $("view"),
  knownGood: $("known-good"),
  knownGoodText: $("known-good-text"),
  knownGoodSave: $("known-good-save"),
  knownGoodForget: $("known-good-forget"),
  pages: $("pages"),
  title: $("view-title"),
  subtitle: $("view-subtitle"),
  iface: $("interface"),
  filter: $("filter"),
  export: $("export"),
  scan: $("scan"),
  connection: $("connection"),
  captureDot: $("capture-dot"),
  captureStatus: $("capture-status"),
  inspector: $("inspector"),
  inspectorTitle: $("inspector-title"),
  inspectorBody: $("inspector-body"),
  options: $("options"),
  optActive: $("opt-active"),
  optCommunity: $("opt-community"),
  optNote: $("opt-note"),
  dhcpIface: $("dhcp-interface"),
  dhcpDevices: $("dhcp-devices"),
  dhcpDevicesCount: $("dhcp-devices-count"),
  toast: $("toast"),
};

const ANALYZER = "analyzer";
/** The table on the DHCP server page. */
const DHCP_TABLE = "dhcp-network";
/** Tables listing devices, where a double click on a row opens the device's packets. */
const DEVICE_TABLES = ["hosts", DHCP_TABLE];

const state = {
  section: "overview",
  returnTo: "hosts", // the section the analyzer was opened from
  snapshot: null,
  interfaces: [],
  filters: new Map(), // section -> text typed in the filter
  sorts: new Map(), // table id -> { column, desc }
  protocolPage: "streams", // which of PROTOCOL_PAGES the streaming protocols show
  lastCheck: "rtsp-client", // the check chosen last, which Live Streams opens
  selected: null, // { table, key, row }: the line the keyboard and the details are at
  inspecting: false, // whether the details are open
  collapsed: new Set(SECTIONS.map((g) => g.group).filter(Boolean)), // every group starts collapsed
  openGroups: new Set(), // expanded row groups, by the key of their line
  lastAnswer: null, // when the engine last answered
  lost: false, // whether it stopped answering
};

const tableById = (id) => state.snapshot?.tables.find((t) => t.id === id);
/** The server and client tools a section has. */
function toolsOf(section) {
  if (section.startsWith("tool-")) return [section.slice(5)];
  return isProtocol(section) ? ["client", "server"].map((page) => protocolTool(section, page)).filter((kind) => kind in TOOLS) : [];
}
/** The tool on show, if any. */
const currentTool = () => toolsOf(state.section).find((kind) => !isProtocol(state.section) || kind === protocolTool(state.section, state.protocolPage));
/** What the page of a section switches between: OMT has no test image, and all live streams share a check. */
function pagesOf(section) {
  if (section === "live-streams") return PROTOCOL_PAGES.filter(({ id }) => id !== "server");
  if (!isProtocol(section)) return [];
  return PROTOCOL_PAGES.filter(({ id }) => id === "streams" || protocolTool(section, id) in TOOLS);
}

/** The name the scan found for the device at `ip`, or nothing. */
function deviceName(ip) {
  const hosts = tableById("hosts");
  const row = hosts?.rows.find((r) => cell(hosts, r, "IP Address") === ip);
  return row ? cell(hosts, row, "Name") : "";
}
/** The table of the page on show, if it has one. */
const currentTable = () => (currentTool() ? undefined : tableById(state.section === "dhcp-server" ? DHCP_TABLE : state.section));

/** Runs an action and tells the user if it fails. True when it worked. */
async function attempt(action) {
  try {
    await action();
    return true;
  } catch (err) {
    showToast(String(err?.message ?? err));
    return false;
  }
}

// ---------- Sidebar ----------

/** Sidebar groups, with table-backed and tool groups filled in. */
function navGroups() {
  const tables = state.snapshot?.tables ?? [];
  return SECTIONS.map((g) => {
    if (!g.group && analyzedDevice()) return { ...g, items: [...g.items, { id: ANALYZER, title: "Packet Analyzer", icon: "protocols" }] };
    if (g.tablePrefix) {
      const items = tables
        .filter((t) => t.id.startsWith(g.tablePrefix))
        .map((t) => ({ id: t.id, title: t.title, icon: VENDOR_ICONS[t.id] ?? "vendors" }));
      return { ...g, items };
    }
    if (g.tools) {
      const tools = g.tools.map((kind) => ({ id: `tool-${kind}`, title: TOOLS[kind].title, icon: g.icon }));
      return { ...g, items: [...(g.items ?? []), ...tools] };
    }
    return g;
  });
}

const groupOf = (section) => navGroups().find((g) => g.items.some((s) => s.id === section));

/** Sidebar groups narrowed to the items matching the search field (by item, group or keyword). */
function visibleGroups() {
  const query = ui.navSearch.value.trim().toLowerCase();
  if (!query) return navGroups();
  const matches = (text) => text?.toLowerCase().includes(query);
  return navGroups()
    .map((g) => (matches(g.group) ? g : { ...g, items: g.items.filter((s) => matches(s.title) || matches(keywordsOf(s))) }))
    .filter((g) => g.items.length);
}

/** Whether a server or client of a section runs. */
const isOn = (id) => toolsOf(id).some(isRunning) || (id === "dhcp-server" && !!state.snapshot?.dhcp);

/** The badge of a collapsed group: what it found, or how many of its tools run. */
function groupBadge({ counts, tools, items }) {
  const found = counts ? (tableById(counts.table)?.rows.length ?? 0) : items.filter((s) => (!s.child || s.separate) && (tools ? isOn(s.id) : tableById(s.id)?.rows.length)).length;
  if (!found) return "";
  const meaning = counts ? `${count(found, counts.noun)} found` : tools ? `${found} running` : `${count(found, "entry", "entries")} with results`;
  return `<span class="badge${tools ? " running" : ""}" title="${meaning}" aria-label="${meaning}">${found}</span>`;
}

/** The badge of a section: how many rows, how many problems, or that it runs. */
function badge(id) {
  if (isOn(id)) return `<span class="badge running">On</span>`;
  if (id === ANALYZER) return state.snapshot?.scanning ? `<span class="badge running">Rec</span>` : "";
  const table = tableById(id);
  if (id === "issues") {
    const found = problems(table);
    const worst = found.some((r) => cell(table, r, "Severity") === "Error") ? "error" : "warning";
    return found.length ? `<span class="badge ${worst}">${found.length}</span>` : "";
  }
  return table?.rows.length ? `<span class="badge">${table.rows.length}</span>` : "";
}

function renderNav() {
  const searching = !!ui.navSearch.value.trim();
  const itemHtml = (s) => {
    const current = s.id === state.section;
    return `<button class="source-item${s.child ? " child" : ""}" data-key="${s.id}" data-section="${s.id}"${current ? ' aria-current="page"' : ""}>
      ${ICONS[s.icon ?? s.id]}<span class="name">${escapeHtml(s.title)}</span>${badge(s.id)}
    </button>`;
  };
  const groupHtml = (g) => {
    const { group, items } = g;
    if (!group) return items.map(itemHtml).join("");
    const open = searching || !state.collapsed.has(group);
    return `<button class="source-group" data-key="group-${escapeHtml(group)}" data-group="${escapeHtml(group)}" aria-expanded="${open}">
        ${ICONS.chevron}<span class="name">${escapeHtml(group)}</span>${open ? "" : groupBadge(g)}
      </button>
      <div class="source-items" data-key="items-${escapeHtml(group)}"${open ? "" : " hidden"}>${items.map(itemHtml).join("")}</div>`;
  };
  patch(ui.nav, visibleGroups().map(groupHtml).join("") || `<p class="footnote nav-empty">No section matches.</p>`);
}

ui.navSearch.addEventListener("input", renderNav);

ui.navSearch.addEventListener("keydown", (e) => {
  const first = e.key === "Enter" && ui.nav.querySelector("[data-section]");
  if (e.key !== "Escape" && !first) return;
  e.stopPropagation();
  ui.navSearch.value = "";
  if (!first) return renderNav();
  selectSection(first.dataset.section);
  ui.view.focus();
});

ui.nav.addEventListener("click", (e) => {
  const button = e.target.closest("button");
  if (!button) return;
  const { group, section } = button.dataset;
  if (section) return selectSection(section);
  if (!state.collapsed.delete(group)) state.collapsed.add(group);
  renderNav();
});

/** In narrow windows the sidebar is a drawer over the page. */
function toggleSidebar(open) {
  ui.window.classList.toggle("nav-open", open);
  ui.navToggle.setAttribute("aria-expanded", String(open));
}
ui.navToggle.addEventListener("click", () => toggleSidebar(!ui.window.classList.contains("nav-open")));
$("nav-backdrop").addEventListener("click", () => toggleSidebar(false));

function selectSection(id) {
  toggleSidebar(false);
  if (id === state.section) return render();
  if (id === ANALYZER) state.returnTo = state.section;
  state.section = id;
  state.collapsed.delete(groupOf(id)?.group); // keep the selected item visible
  state.selected = null;
  state.inspecting = false;
  ui.filter.value = state.filters.get(id) ?? "";
  ui.view.replaceChildren();
  ui.view.scrollTop = 0;
  render();
}

// ---------- Views ----------

function render() {
  if (!state.snapshot) return;
  renderNav();
  updateToolbar();
  updateStatus();
  updateDhcp();
  renderPageSwitch();
  renderKnownGood();
  const kind = currentTool();
  if (kind) renderToolPage(kind);
  else if (state.section === "dhcp-server") renderDhcpPage();
  else if (state.section === ANALYZER) renderAnalyzerPage();
  else if (state.section === "overview") renderOverview();
  else renderTablePage(currentTable());
  renderInspector();
}

function setTitle(title, subtitle = "") {
  ui.title.textContent = title;
  ui.subtitle.textContent = subtitle;
}

const sectionTitle = () => groupOf(state.section)?.items.find((s) => s.id === state.section).title ?? "";

/** The switch between the pages of a streaming protocol; a dot marks a tool that runs. */
function renderPageSwitch() {
  const pages = pagesOf(state.section);
  ui.pages.hidden = !pages.length;
  const shown = currentTool() ? state.protocolPage : "streams";
  const button = ({ id, title }) => {
    const on = isRunning(protocolTool(state.section, id));
    return `<button data-key="${id}" data-page="${id}" aria-pressed="${id === shown}">${title}${on ? ` <span class="dot ok" role="img" aria-label="running"></span>` : ""}</button>`;
  };
  patch(ui.pages, pages.map(button).join(""));
}

/** Above the changes: what the network is compared with. */
function renderKnownGood() {
  const { knownGood, scanning } = state.snapshot;
  ui.knownGood.hidden = state.section !== "changes";
  ui.knownGoodText.textContent = knownGood
    ? `${knownGood.network} compared with ${count(knownGood.devices, "device")} saved ${new Date(knownGood.saved * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}`
    : "No known good state saved for this network";
  ui.knownGoodSave.textContent = knownGood ? "Save Again" : "Save as Known Good";
  ui.knownGoodSave.disabled = !scanning;
  ui.knownGoodForget.disabled = !scanning;
  ui.knownGoodForget.hidden = !knownGood;
}

/** Saves or forgets the known good state, which can be undone. */
async function changeKnownGood(command, message) {
  if (!(await attempt(() => invoke(command)))) return;
  await refresh();
  showUndo(message, "restore_known_good");
}
ui.knownGoodSave.addEventListener("click", () => changeKnownGood("save_known_good", "Saved as known good"));
ui.knownGoodForget.addEventListener("click", () => changeKnownGood("forget_known_good", "Known good state forgotten"));

/** What the empty page of changes says. */
function changesHint() {
  if (state.snapshot.knownGood) return "Every device is as it was when the known good state was saved.";
  return "When everything on the network works, save it as known good. Scans then list the devices that are new, missing or changed.";
}

function selectPage(page) {
  if (page === "client" && state.section === "live-streams") return openCheck(state.lastCheck);
  state.protocolPage = page;
  state.selected = null;
  state.inspecting = false;
  ui.view.replaceChildren();
  ui.view.scrollTop = 0;
  render();
}
ui.pages.addEventListener("click", (e) => {
  const page = e.target.closest("[data-page]")?.dataset.page;
  if (page) selectPage(page);
});

/** Opens the check `kind`, such as `rtsp-client`. */
function openCheck(kind) {
  state.lastCheck = kind;
  state.protocolPage = "client";
  selectSection(sectionOfCheck(kind));
}

/** Saves the stream a check is set to, so that scans check it. */
async function saveStream(check) {
  if (await attempt(() => invoke("save_stream", { check }))) showToast("Stream saved. Scans check it from now on.", { kind: "note" });
  await refresh();
}

async function removeStream({ protocol, address }) {
  if (await attempt(() => invoke("remove_stream", { protocol, address }))) closeInspector();
  await refresh();
}

function renderAnalyzerPage() {
  const { ip, name } = analyzedDevice();
  setTitle("Packet Analyzer", name ? `${ip} · ${name}` : ip);
  renderAnalyzer();
}

function renderToolPage(kind) {
  setTitle(sectionTitle(), isRunning(kind) ? "Running" : "");
  if (ui.view.querySelector(`.tool[data-kind="${kind}"]`)) updateTool(kind);
  else renderTool(kind);
}

function renderOverview() {
  const { scanning, interface: iface, elapsedSecs } = state.snapshot;
  setTitle("Overview", scanning ? `${iface.label} · ${formatElapsed(elapsedSecs)}` : "Not scanning");
  drawOverview(ui.view, state.snapshot);
}

/** The lines of a table as shown: filtered, sorted and grouped. */
function currentLines(table) {
  const sort = state.sorts.get(table.id);
  const query = table.id === DHCP_TABLE ? "" : ui.filter.value;
  const rows = matchingRows(table, query, sort);
  return { rows, lines: linesOf(table, rows, { openGroups: state.openGroups, searching: !!query.trim(), sort }) };
}

function renderTablePage(table) {
  const title = sectionTitle();
  if (!table) return setTitle(title);
  const { rows, lines } = currentLines(table);
  setTitle(title, describeRows(table, rows));
  if (!table.rows.length) {
    const pages = pagesOf(table.id).map(({ id }) => id);
    const hint = table.id === "changes" ? changesHint() : HINTS[table.id] ?? (pages.length ? STREAMS_HINT : scanHint());
    return patch(ui.view, emptyState(`No ${table.title}`, hint, emptyStreamActions(pages)));
  }
  if (!rows.length) {
    const clear = `<button class="button" data-action="clear-filter">Clear Filter</button>`;
    return patch(ui.view, emptyState(`Nothing matches “${ui.filter.value.trim()}”`, `${describeRows(table, rows)} in ${title}.`, clear));
  }
  drawTable(ui.view, ui.view, table, lines, { sort: state.sorts.get(table.id), selected: state.selected?.key });
}

function renderDhcpPage() {
  setTitle("DHCP Server", state.snapshot.dhcp ? "Running" : "");
  showDhcpPage(ui.view, ui.iface.value);
  const table = currentTable();
  ui.dhcpDevicesCount.textContent = table?.rows.length ? describeRows(table, table.rows) : "";
  if (!table?.rows.length) {
    const active = state.snapshot.scanning || state.snapshot.dhcp;
    const hint = active ? scanHint() : "Start a scan or the server to see the devices on this network.";
    return patch(ui.dhcpDevices, `<div class="card-empty">${escapeHtml(hint)}</div>`);
  }
  drawTable(ui.dhcpDevices, ui.view, table, currentLines(table).lines, { sort: state.sorts.get(table.id), selected: state.selected?.key });
}

const emptyState = (title, message, action = "") =>
  `<div class="empty">${ICONS.mdns}<h2>${escapeHtml(title)}</h2><p>${escapeHtml(message)}</p>${action}</div>`;

/** What an empty page of streams offers instead, as far as it has `pages` for it. */
function emptyStreamActions(pages) {
  if (!pages.length) return "";
  const image = pages.includes("server");
  return `<p>You can still check a stream by its address${image ? ", or send a test image to a player" : ""}.</p>
    <div class="empty-actions"><button class="button" data-page="client">Check a Stream</button>${image ? `<button class="button" data-page="server">Send Test Image</button>` : ""}</div>`;
}

const scanHint = () => (state.snapshot.scanning ? "Listening on the network…" : "Start a scan to discover devices.");

function updateToolbar() {
  const { scanning } = state.snapshot;
  const probing = ui.optActive.checked;
  ui.scan.textContent = scanning ? "Stop Scan" : probing ? "Start Scan" : "Start Listening";
  ui.scan.title = probing || scanning ? "" : "Active probing is off in Settings: AvaScan only listens";
  ui.scan.classList.toggle("primary", !scanning);
  ui.scan.classList.toggle("destructive", scanning);
  ui.scan.disabled = !scanning && !state.interfaces.length; // A running scan can always be stopped.
  ui.iface.disabled = scanning;
  ui.optNote.hidden = !scanning;
  const table = state.section !== "dhcp-server" && currentTable();
  ui.filter.parentElement.hidden = !table;
  ui.export.hidden = !table;
  ui.export.disabled = !table?.rows?.length;
}

/** The footer of the sidebar, and the banner while the engine does not answer. */
function updateStatus() {
  const status = state.snapshot.captureStatus;
  const capturing = status.startsWith("Capturing");
  ui.connection.hidden = !state.lost;
  ui.connection.textContent = `Connection to AvaScan lost. Showing data from ${state.lastAnswer?.toLocaleTimeString()}, trying again…`;
  ui.captureStatus.textContent = state.lost ? "Not connected" : capturing ? "Capturing packets" : status || "Packet capture idle";
  ui.captureStatus.title = state.lost ? "" : status;
  ui.captureDot.className = `dot ${state.lost ? "bad" : capturing ? "ok" : captureProblem(status) ? "warn" : ""}`;
}

// ---------- Selection and details ----------

/** Moves to a line of the table on show, and opens its details with `inspect`. */
function selectLine(table, line, { inspect = false } = {}) {
  state.selected = { table: table.id, key: line.key, row: line.row };
  state.inspecting = !!line.row && (inspect || state.inspecting);
  render();
}

function renderInspector() {
  const table = state.selected && tableById(state.selected.table);
  ui.inspector.hidden = !state.inspecting || !table;
  if (ui.inspector.hidden) return;
  const current = table.rows.find((r) => r.key === state.selected.key);
  state.selected.row = current ?? state.selected.row;
  const panel = { title: ui.inspectorTitle, body: ui.inspectorBody };
  drawInspector(panel, table, state.selected.row, { gone: !current, hosts: tableById("hosts") });
}

function closeInspector() {
  state.inspecting = false;
  render();
  ui.view.querySelector(".table")?.focus({ preventScroll: true });
}

/** Opens the preview window for a stream or NDI source. */
const preview = ({ title, ...stream }) => openPreview({ port: 0, ...stream }, title);

/** Opens the packet analyzer for a device. */
async function analyze(device) {
  if (await attempt(() => openAnalyzer(device))) selectSection(ANALYZER);
}

/** Opens the packets of a device, the check of a stream, or the preview of an NDI source. Returns false for other rows. */
function openRow(table, row) {
  const device = DEVICE_TABLES.includes(table.id) && deviceOf(table, row);
  const stream = streamOf(table, row);
  const source = previewOf(table, row);
  if (device) analyze(device);
  else if (stream) attempt(() => checkStream(stream));
  else if (source) preview(source);
  else return false;
  return true;
}

function toggleRowGroup(key, open = !state.openGroups.has(key)) {
  if (open) state.openGroups.add(key);
  else state.openGroups.delete(key);
}

ui.view.addEventListener("click", (e) => {
  if (e.target.closest("[data-action='clear-filter']")) {
    setFilter("");
    return ui.filter.focus();
  }
  const { section, page } = e.target.closest("[data-section], [data-page]")?.dataset ?? {};
  if (section) return selectSection(section);
  if (page) return selectPage(page);
  const table = tableById(e.target.closest("table[data-table]")?.dataset.table);
  if (!table) return;
  const column = e.target.closest("[data-column]")?.dataset.column;
  if (column) return sortBy(table, column);
  const key = e.target.closest("tr[aria-rowindex]")?.dataset.key;
  const line = key && currentLines(table).lines.find((l) => l.key === key);
  if (!line) return;
  if (!line.row) toggleRowGroup(key);
  // A click shows a row's details; a double click goes on from there.
  if (e.detail === 2 && line.row && openRow(table, line.row)) return;
  if (!window.getSelection().toString()) selectLine(table, line, { inspect: true });
});

/** Sorts by a column: ascending, then descending, then in the original order. */
function sortBy(table, column) {
  const current = state.sorts.get(table.id);
  if (current?.column !== column) state.sorts.set(table.id, { column, desc: false });
  else if (!current.desc) state.sorts.set(table.id, { column, desc: true });
  else state.sorts.delete(table.id);
  render();
}

// Tables are one stop for the Tab key; the arrow keys move from line to line.
ui.view.addEventListener("keydown", (e) => {
  const table = e.target.matches("table[data-table]") && tableById(e.target.dataset.table);
  if (!table) return;
  const { lines } = currentLines(table);
  const at = lines.findIndex((l) => l.key === state.selected?.key);
  const line = lines[at];
  const page = Math.max(1, Math.floor(ui.view.clientHeight / 32));
  const moves = { ArrowDown: at + 1, ArrowUp: at < 0 ? 0 : at - 1, PageDown: at + page, PageUp: at - page, Home: 0, End: lines.length - 1 };
  if (e.key in moves && !e.altKey && !e.metaKey && !e.ctrlKey) {
    e.preventDefault();
    const to = Math.min(Math.max(moves[e.key], 0), lines.length - 1);
    revealLine(ui.view, e.target.parentElement, to);
    return selectLine(table, lines[to]);
  }
  if (!line) return;
  if (e.key === "Enter" && line.row) {
    e.preventDefault();
    const device = (e.metaKey || e.ctrlKey) && deviceOf(table, line.row);
    return device ? analyze(device) : selectLine(table, line, { inspect: true });
  }
  if (line.row) return;
  if (e.key === "Enter" || e.key === " ") toggleRowGroup(line.key);
  else if (e.key === "ArrowRight" || e.key === "ArrowLeft") toggleRowGroup(line.key, e.key === "ArrowRight");
  else return;
  e.preventDefault();
  render();
});

// Only the lines in view are drawn: draw the next ones while scrolling.
let scrollFrame = 0;
ui.view.addEventListener("scroll", () => {
  if (!ui.view.querySelector("table[data-table]")) return;
  cancelAnimationFrame(scrollFrame);
  scrollFrame = requestAnimationFrame(render);
});
window.addEventListener("resize", render);

document.addEventListener("click", (e) => {
  const url = e.target.closest(".link-button[data-url]")?.dataset.url;
  if (!url) return;
  e.stopPropagation();
  openLink(url);
}, true);

// Copying without a text selection takes the selected row.
document.addEventListener("copy", (e) => {
  const { row, table } = state.selected ?? {};
  if (!row || window.getSelection().toString() || e.target.closest?.("input, textarea")) return;
  e.clipboardData.setData("text/plain", rowText(tableById(table), row));
  e.preventDefault();
});

ui.inspectorBody.addEventListener("click", (e) => {
  const button = e.target.closest("button[data-action]");
  if (!button) return;
  const table = tableById(state.selected.table);
  const { action, host } = button.dataset;
  if (action === "analyze") analyze(deviceOf(table, state.selected.row));
  else if (action === "copy") {
    copyText(rowText(table, state.selected.row));
    showToast("Copied", { kind: "note" });
  } else if (action === "preview") {
    preview(previewOf(table, state.selected.row));
  } else if (action === "check-stream") {
    const stream = streamOf(table, state.selected.row);
    attempt(() => checkStream(stream));
  } else if (action === "remove-stream") {
    removeStream(streamOf(table, state.selected.row));
  } else if (action === "show-host") {
    selectSection("hosts");
    setFilter("");
    const { lines } = currentLines(currentTable());
    const at = lines.findIndex((l) => l.key === host);
    if (at < 0) return;
    revealLine(ui.view, ui.view, at);
    selectLine(currentTable(), lines[at], { inspect: true });
  }
});

ui.inspectorBody.addEventListener("change", (e) => {
  if (!e.target.matches("[data-action='client']") || !e.target.value) return;
  const kind = e.target.value;
  e.target.value = "";
  prefillTool(kind, deviceOf(tableById(state.selected.table), state.selected.row).ip);
  selectSection(`tool-${kind}`);
});

$("inspector-close").addEventListener("click", closeInspector);

// ---------- Toolbar ----------

function setFilter(text) {
  ui.filter.value = text;
  state.filters.set(state.section, text);
  ui.view.scrollTop = 0;
  render();
}

ui.filter.addEventListener("input", () => setFilter(ui.filter.value));

ui.scan.addEventListener("click", async () => {
  await attempt(async () => {
    if (state.snapshot?.scanning) return invoke("stop_scan");
    const options = { activeProbing: ui.optActive.checked, snmpCommunity: ui.optCommunity.value || "public" };
    await invoke("start_scan", { interface: ui.iface.value, options });
  });
  await refresh();
});

$("clear").addEventListener("click", async () => {
  if (!(await attempt(() => invoke("clear_results")))) return;
  state.selected = null;
  state.inspecting = false;
  await refresh();
  showUndo("Results cleared", "restore_results");
});

ui.export.addEventListener("click", () => {
  const table = currentTable();
  save("save_text", { name: `avascan-${table.id}.csv`, text: toCsv(table, currentLines(table).rows) });
});

/** Saves a file through the desktop's dialog or the browser's downloads. */
async function save(command, args) {
  await attempt(async () => {
    if (await invoke(command, args)) showToast(`Saved ${args.name}`, { kind: "note" });
  });
}

// ---------- Settings ----------

function loadOptions() {
  try {
    const { active = true, community = "public" } = JSON.parse(localStorage.getItem(OPTIONS_KEY)) ?? {};
    ui.optActive.checked = active;
    ui.optCommunity.value = community;
  } catch {
    // unreadable settings: keep the defaults
  }
}

ui.options.addEventListener("change", () => {
  localStorage.setItem(OPTIONS_KEY, JSON.stringify({ active: ui.optActive.checked, community: ui.optCommunity.value }));
  render();
});

function openSettings() {
  if (ui.options.open) return;
  ui.options.showModal();
  attempt(loadApps);
}
$("settings").addEventListener("click", openSettings);

/** What stops when AvaScan restarts, or nothing. */
function runningWork() {
  if (state.snapshot?.scanning) return "A scan is running";
  if (state.snapshot?.dhcp) return "The DHCP server is running";
  if (Object.keys(TOOLS).some(isRunning)) return "A test server or client is running";
  return "";
}

// ---------- Keyboard ----------

function focusSearch() {
  const field = ui.filter.parentElement.hidden ? ui.view.querySelector("input[type='search']") : ui.filter;
  field?.focus();
  field?.select();
  return !!field;
}

function focusSections() {
  toggleSidebar(true);
  ui.navSearch.focus();
  ui.navSearch.select();
  return true;
}

const SHORTCUTS = {
  f: focusSearch,
  k: focusSections,
  ",": () => (openSettings(), true),
  // A web page leaves Ctrl+R to the browser.
  ...(window.__TAURI__ && { r: () => (ui.scan.click(), true) }),
};

document.addEventListener("keydown", (e) => {
  if (ui.options.open) return;
  if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey) {
    if (SHORTCUTS[e.key.toLowerCase()]?.()) e.preventDefault();
    return;
  }
  if (e.key !== "Escape" || e.defaultPrevented) return;
  if (e.target === ui.filter && ui.filter.value) setFilter("");
  else if (ui.window.classList.contains("nav-open")) toggleSidebar(false);
  else if (state.inspecting) closeInspector();
  else if (state.section === ANALYZER && !e.target.matches("input")) selectSection(state.returnTo);
});

// ---------- Messages ----------

/** Shows a short message, with an optional action such as Undo. */
function showToast(message, { kind = "error", action, ms = TOAST_MS } = {}) {
  ui.toast.className = `toast ${kind}`;
  ui.toast.replaceChildren(message);
  if (action) {
    const button = Object.assign(document.createElement("button"), { className: "button", textContent: action.label });
    button.addEventListener("click", () => {
      ui.toast.hidden = true;
      action.run();
    });
    ui.toast.append(button);
  }
  ui.toast.hidden = false;
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => (ui.toast.hidden = true), ms);
}

/** Shows a message with an Undo button that runs `command`. */
function showUndo(message, command) {
  const run = async () => {
    await attempt(() => invoke(command));
    await refresh();
  };
  showToast(message, { kind: "note", action: { label: "Undo", run }, ms: UNDO_MS });
}

// ---------- Polling ----------

function formatElapsed(secs) {
  const h = Math.floor(secs / 3600);
  const m = String(Math.floor(secs / 60) % 60).padStart(2, "0");
  const s = String(secs % 60).padStart(2, "0");
  return h ? `${h}:${m}:${s}` : `${m}:${s}`;
}

/** Lists the interfaces to choose from; the chosen one stays chosen. */
function showInterfaces(interfaces) {
  state.interfaces = interfaces;
  const options = state.interfaces.length
    ? state.interfaces.map((i) => `<option value="${escapeHtml(i.name)}" data-key="${escapeHtml(i.name)}">${escapeHtml(i.label)}</option>`).join("")
    : `<option value="">No network interfaces</option>`;
  for (const select of [ui.iface, ui.dhcpIface]) patch(select, options);
}

let asked = 0;
let answered = 0;

/** Fetches the current state and shows it; an answer overtaken by a newer one is dropped. */
async function refresh() {
  const turn = ++asked;
  try {
    // Interfaces too: adapters come and go, and their addresses change.
    const [snapshot, interfaces] = await Promise.all([invoke("snapshot"), invoke("interfaces"), pollTools(), pollAnalyzer(state.section === ANALYZER)]);
    if (turn < answered) return;
    answered = turn;
    showInterfaces(interfaces);
    state.snapshot = snapshot;
    state.lastAnswer = new Date();
    state.lost = false;
    if (snapshot.interface) ui.iface.value = snapshot.interface.name;
  } catch {
    state.lost = true;
  }
  render();
}

/** Polls once a second, one request at a time. */
async function poll() {
  if (!document.hidden) await refresh();
  setTimeout(poll, POLL_MS);
}
document.addEventListener("visibilitychange", () => document.hidden || refresh());

document.body.classList.toggle("platform-macos", !!window.__TAURI__ && navigator.userAgent.includes("Mac"));
loadOptions();
initApps({ invoke, toast: showToast });
initPlayer({ invoke });
initTools({ invoke, attempt, refresh, save, view: ui.view, deviceName, openCheck, saveStream });
initAnalyzer({
  invoke,
  attempt,
  save,
  view: ui.view,
  snapshot: () => state.snapshot,
  back: () => selectSection(state.returnTo),
  close: async () => {
    selectSection(state.returnTo);
    await attempt(closeAnalyzer);
    render();
  },
});
initUpdate({ invoke, busy: runningWork, openSettings });
initDhcp({ invoke, attempt, refresh, snapshot: () => state.snapshot, interfaces: () => state.interfaces });
poll();
