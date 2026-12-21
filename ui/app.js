// AvaScan front end: polls the Rust engine for snapshots and renders them.

import { SECTIONS, TILES, ICONS, ACTIONS_WIDTH, cell, columnWidth, isMonoColumn } from "./sections.js";
import { TOOLS, initTools, pollTools, renderTool, updateTool, isRunning } from "./tools.js";
import { initAnalyzer, openAnalyzer, closeAnalyzer, pollAnalyzer, renderAnalyzer, analyzedDevice } from "./analyzer.js";
import { initApps, linkKind, loadApps, openLink } from "./apps.js";

const POLL_MS = 1000;
// The desktop app, the web edition (avascan-web marks the page it serves), or sample data.
const invoke =
  window.__TAURI__?.core.invoke ??
  (document.querySelector('meta[name="avascan-backend"][content="web"]')
    ? (await import("./web.js")).invoke
    : (await import("./preview.js")).invoke);

const $ = (id) => document.getElementById(id);
const ui = {
  nav: $("nav"),
  navSearch: $("nav-search"),
  view: $("view"),
  title: $("view-title"),
  subtitle: $("view-subtitle"),
  iface: $("interface"),
  filter: $("filter"),
  scan: $("scan"),
  captureDot: $("capture-dot"),
  captureStatus: $("capture-status"),
  inspector: $("inspector"),
  inspectorTitle: $("inspector-title"),
  inspectorBody: $("inspector-body"),
  options: $("options"),
  optActive: $("opt-active"),
  optCommunity: $("opt-community"),
  dhcpPage: $("dhcp-page"),
  dhcpIface: $("dhcp-interface"),
  dhcpServer: $("dhcp-server-ip"),
  dhcpPrefix: $("dhcp-prefix"),
  dhcpStart: $("dhcp-pool-start"),
  dhcpEnd: $("dhcp-pool-end"),
  dhcpRouter: $("dhcp-router"),
  dhcpDns: $("dhcp-dns"),
  dhcpLease: $("dhcp-lease"),
  dhcpToggle: $("dhcp-toggle"),
  dhcpStatus: $("dhcp-status"),
  dhcpDevices: $("dhcp-devices"),
  dhcpDevicesCount: $("dhcp-devices-count"),
};

const state = {
  section: "overview", // a sidebar section, or ANALYZER while a device's packets are shown
  returnTo: "hosts", // the section the analyzer was opened from
  snapshot: null,
  sort: {}, // table id -> { column, desc }
  selected: null, // { table, key }
  collapsed: new Set(SECTIONS.map((g) => g.group).filter(Boolean)), // every group starts collapsed
  openGroups: new Set(), // expanded row groups, as "table id \u0001 value"
  navKey: "",
};

const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

const ANALYZER = "analyzer";
/** Columns that may hold the address of a device, in order of preference. */
const ADDRESS_COLUMNS = ["IP Address", "Address", "Mgmt Address"];
const NAME_COLUMNS = ["Hostname", "Device", "Name", "Label", "System Name"];
/** Tables listing devices, where a double click on a row opens the device's packets. */
const DEVICE_TABLES = ["hosts", "dhcp-network"];

const tableById = (id) => state.snapshot?.tables.find((t) => t.id === id);
const sectionById = (id) => navGroups().flatMap((g) => g.items).find((s) => s.id === id);
const rowKey = (row) => row.cells.slice(0, 3).join("\u0001");

// ---------- Sidebar ----------

const toolKind = (section) => (section.startsWith("tool-") ? section.slice(5) : null);

/** Sidebar groups, with table-backed and tool groups filled in. */
function navGroups() {
  const tables = state.snapshot?.tables ?? [];
  return SECTIONS.map((g) => {
    if (g.tablePrefix) {
      const items = tables.filter((t) => t.id.startsWith(g.tablePrefix)).map((t) => ({ id: t.id, title: t.title, icon: g.icon }));
      return { ...g, items };
    }
    if (g.tools) {
      const tools = g.tools.map((kind) => ({ id: `tool-${kind}`, title: TOOLS[kind].title, icon: g.icon }));
      return { ...g, items: [...(g.items ?? []), ...tools] };
    }
    return g;
  });
}

/** Sidebar groups narrowed to the items matching the search field (by item or group name). */
function visibleGroups() {
  const query = ui.navSearch.value.trim().toLowerCase();
  if (!query) return navGroups();
  const matches = (text) => text?.toLowerCase().includes(query);
  return navGroups()
    .map((g) => (matches(g.group) ? g : { ...g, items: g.items.filter((s) => matches(s.title)) }))
    .filter((g) => g.items.length);
}

function renderNav() {
  const searching = !!ui.navSearch.value.trim();
  ui.nav.innerHTML = visibleGroups()
    .map(({ group, items }) => {
      const list = items
        .map(
          (s) => `<button class="source-item" data-section="${s.id}">
            ${ICONS[s.icon ?? s.id]}<span class="name">${escapeHtml(s.title)}</span><span class="badge" data-count="${s.id}"></span>
          </button>`,
        )
        .join("");
      if (!group) return list;
      const collapsed = !searching && state.collapsed.has(group);
      return `<button class="source-group${collapsed ? " collapsed" : ""}" data-group="${escapeHtml(group)}" aria-expanded="${!collapsed}">
          ${ICONS.chevron}<span>${escapeHtml(group)}</span>
        </button>
        <div class="source-items"${collapsed ? " hidden" : ""}>${list}</div>`;
    })
    .join("");
}

/** Re-renders the sidebar when the set of tables changes (the first snapshot). */
function syncNav() {
  const key = (state.snapshot?.tables ?? []).map((t) => t.id).join();
  if (key !== state.navKey) {
    state.navKey = key;
    renderNav();
  }
}

function toggleGroup(group) {
  if (!state.collapsed.delete(group)) state.collapsed.add(group);
  renderNav();
  updateNav();
}

ui.navSearch.addEventListener("input", () => {
  renderNav();
  updateNav();
});

ui.navSearch.addEventListener("keydown", (e) => {
  const first = e.key === "Enter" && ui.nav.querySelector("[data-section]");
  if (e.key !== "Escape" && !first) return;
  ui.navSearch.value = "";
  renderNav();
  if (first) selectSection(first.dataset.section);
  else updateNav();
});

ui.nav.addEventListener("click", (e) => {
  const header = e.target.closest("[data-group]");
  if (header) return toggleGroup(header.dataset.group);
  const item = e.target.closest("[data-section]");
  if (item) selectSection(item.dataset.section);
});

function updateNav() {
  syncNav();
  for (const el of ui.nav.querySelectorAll(".source-item")) {
    el.classList.toggle("selected", el.dataset.section === (state.section === ANALYZER ? state.returnTo : state.section));
    el.classList.toggle("unseen", el.dataset.section.startsWith("vendor-") && !tableById(el.dataset.section)?.rows.length);
  }
  for (const badge of ui.nav.querySelectorAll("[data-count]")) {
    const table = tableById(badge.dataset.count);
    const kind = toolKind(badge.dataset.count);
    if (kind || badge.dataset.count === "dhcp-server") {
      badge.textContent = (kind ? isRunning(kind) : state.snapshot?.dhcp) ? "On" : "";
      badge.className = "badge running";
    } else if (table?.id === "issues") {
      const problems = table.rows.filter((r) => r.cells[0] !== "Info");
      badge.textContent = problems.length || "";
      badge.className = `badge ${problems.some((r) => r.cells[0] === "Error") ? "error" : problems.length ? "warning" : ""}`;
    } else {
      badge.textContent = table?.rows.length || "";
    }
  }
}

function selectSection(id) {
  if (state.section === ANALYZER) closeAnalyzer();
  state.section = id;
  const group = navGroups().find((g) => g.items.some((s) => s.id === id))?.group;
  if (state.collapsed.delete(group)) renderNav(); // keep the selected item visible
  ui.view.innerHTML = "";
  state.selected = null;
  ui.filter.value = "";
  ui.view.scrollTop = 0;
  closeInspector();
  render();
}

// ---------- Views ----------

function render() {
  updateNav();
  updateToolbar();
  updateDhcp();
  const kind = toolKind(state.section);
  if (kind) renderToolPage(kind);
  else if (state.section === "dhcp-server") renderDhcpPage();
  else if (state.section === ANALYZER) renderAnalyzerPage();
  else if (state.section === "overview") renderOverview();
  else renderTable(tableById(state.section));
}

function renderAnalyzerPage() {
  const { ip, name } = analyzedDevice();
  ui.title.textContent = "Packet Analyzer";
  ui.subtitle.textContent = name ? `${ip} · ${name}` : ip;
  renderAnalyzer();
}

/** The device a table row describes, if the row names an IPv4 address. */
function deviceOf(table, row) {
  const pick = (columns) => columns.map((c) => cell(table, row, c)).find(Boolean) ?? "";
  const ip = ADDRESS_COLUMNS.map((c) => cell(table, row, c)).find(isIp);
  return ip ? { ip, name: pick(NAME_COLUMNS) } : null;
}

/** Opens the packet analyzer for a device. */
async function analyze(device) {
  state.returnTo = state.section === ANALYZER ? state.returnTo : state.section;
  state.section = ANALYZER;
  closeInspector();
  ui.view.innerHTML = "";
  try {
    await openAnalyzer(device);
  } catch (err) {
    showToast(String(err));
  }
  render();
}

function renderToolPage(kind) {
  ui.title.textContent = TOOLS[kind].title;
  ui.subtitle.textContent = isRunning(kind) ? "Running" : "";
  if (ui.view.querySelector(`.tool[data-kind="${kind}"]`)) updateTool(kind);
  else renderTool(kind);
}

function updateToolbar() {
  const snap = state.snapshot;
  const scanning = snap?.scanning;
  ui.scan.textContent = scanning ? "Stop Scan" : "Start Scan";
  ui.scan.classList.toggle("primary", !scanning);
  ui.scan.classList.toggle("destructive", !!scanning);
  ui.iface.disabled = !!scanning;
  ui.scan.disabled = !scanning && !state.interfaces.length; // A running scan can always be stopped.
  ui.filter.parentElement.hidden = !tableById(state.section);

  const capture = snap?.captureStatus || "Packet capture idle";
  ui.captureStatus.textContent = capture.startsWith("Capturing") ? "Capturing packets" : capture;
  ui.captureStatus.title = capture;
  ui.captureDot.className = `dot ${capture.startsWith("Capturing") ? "ok" : capture.startsWith("Unavailable") ? "warn" : ""}`;
}

function emptyState(title, message) {
  return `<div class="empty">${ICONS.mdns}<h3>${escapeHtml(title)}</h3><div>${escapeHtml(message)}</div></div>`;
}

function renderOverview() {
  const snap = state.snapshot;
  ui.title.textContent = "Overview";
  ui.subtitle.textContent = snap?.scanning ? `${snap.interface.label} · ${formatElapsed(snap.elapsedSecs)}` : "Not scanning";

  if (!snap) return;
  const tiles = TILES.map((tile) => {
    const table = tableById(tile.id);
    const count = table ? (tile.count ? tile.count(table) : table.rows.length) : 0;
    return `<button class="tile" data-section="${tile.id}">
      <span class="tile-label">${ICONS[tile.id]}${tile.title}</span>
      <span class="tile-value">${count}</span>
    </button>`;
  }).join("");

  const banner = snap.captureStatus.startsWith("Unavailable")
    ? `<div class="banner">${ICONS.events}<span>Packet capture ${escapeHtml(snap.captureStatus.toLowerCase())}. VLAN, multicast, LLDP and protocol analysis need it.</span></div>`
    : "";

  ui.view.innerHTML = `${banner}<div class="overview">
    <div class="tiles">${tiles}</div>
    <div class="cards">${issuesCard()}${timingCard()}${protocolCard()}${activityCard()}</div>
  </div>`;
  ui.view.querySelectorAll("[data-section]").forEach((el) =>
    el.addEventListener("click", () => selectSection(el.dataset.section)),
  );
}

function issuesCard() {
  const table = tableById("issues");
  const order = { Error: 0, Warning: 1, Info: 2 };
  const rows = [...(table?.rows ?? [])]
    .sort((a, b) => order[a.cells[0]] - order[b.cells[0]])
    .slice(0, 6)
    .map(
      (r) => `<div class="list-row">
        <span class="severity ${escapeHtml(r.cells[0].toLowerCase())}"></span>
        <span class="primary-text">${escapeHtml(cell(table, r, "Problem"))}</span>
        <span class="secondary-text">${escapeHtml(cell(table, r, "Subject"))}</span>
      </div>`,
    )
    .join("");
  return `<div class="card" data-section="issues"><h2>Issues</h2>${rows || `<div class="card-empty">No problems found</div>`}</div>`;
}

function timingCard() {
  const ptp = tableById("ptp");
  const masters = ptp?.rows.filter((r) => r.highlight) ?? [];
  const rows = masters
    .map(
      (r) => `<div class="list-row">
        <span class="pill">GM</span>
        <span class="primary-text mono">${escapeHtml(cell(ptp, r, "Clock ID"))}</span>
        <span class="secondary-text">${escapeHtml(cell(ptp, r, "Version"))} · domain ${escapeHtml(cell(ptp, r, "Domain"))} · class ${escapeHtml(cell(ptp, r, "Class"))}</span>
      </div>`,
    )
    .join("");
  return `<div class="card"><h2>PTP Grandmasters</h2>${rows || `<div class="card-empty">No grandmaster seen yet</div>`}</div>`;
}

function protocolCard() {
  const table = tableById("protocols");
  const top = [...(table?.rows ?? [])]
    .sort((a, b) => Number(cell(table, b, "Bytes")) - Number(cell(table, a, "Bytes")))
    .slice(0, 8);
  const rows = top
    .map((r) => {
      const share = parseFloat(cell(table, r, "Share")) || 0;
      return `<div class="list-row">
        <span class="primary-text">${escapeHtml(cell(table, r, "Protocol"))}</span>
        <span class="secondary-text">${escapeHtml(cell(table, r, "Rate"))}</span>
        <span class="bar"><span style="width:${Math.max(share, 1).toFixed(1)}%"></span></span>
      </div>`;
    })
    .join("");
  return `<div class="card"><h2>Top Protocols</h2>${rows || `<div class="card-empty">No traffic captured yet</div>`}</div>`;
}

function activityCard() {
  const table = tableById("events");
  const rows = (table?.rows ?? [])
    .slice(0, 8)
    .map(
      (r) => `<div class="list-row">
        <span class="primary-text">${escapeHtml(cell(table, r, "Message"))}</span>
        <span class="secondary-text">${escapeHtml(cell(table, r, "Time"))}</span>
      </div>`,
    )
    .join("");
  return `<div class="card"><h2>Recent Activity</h2>${rows || `<div class="card-empty">Start a scan to discover devices</div>`}</div>`;
}

function visibleRows(table) {
  const query = ui.filter.value.trim().toLowerCase();
  let rows = query ? table.rows.filter((r) => r.cells.some((c) => c.toLowerCase().includes(query))) : [...table.rows];
  const sort = state.sort[table.id];
  if (sort) {
    const i = table.columns.indexOf(sort.column);
    const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
    rows.sort((a, b) => collator.compare(a.cells[i], b.cells[i]) * (sort.desc ? -1 : 1));
  }
  return rows;
}

function renderTable(table) {
  const section = sectionById(state.section);
  ui.title.textContent = section?.title ?? "";
  if (!table) return;
  const rows = visibleRows(table);
  const grouping = section?.groupBy ? table.columns.indexOf(section.groupBy) : -1;
  const items = rows.length === table.rows.length ? `${rows.length} items` : `${rows.length} of ${table.rows.length} items`;
  const devices = grouping >= 0 ? `${new Set(rows.map((r) => r.cells[grouping])).size} devices · ` : "";
  ui.subtitle.textContent = devices + items;

  if (!table.rows.length) {
    ui.view.innerHTML = emptyState(`No ${table.title}`, scanHint());
    return;
  }
  const scrollTop = ui.view.scrollTop;
  ui.view.innerHTML = tableHtml(table, rows, section);
  ui.view.scrollTop = scrollTop;
  if (state.selected) showInspector(table, rows.find((r) => rowKey(r) === state.selected.key));
}

const scanHint = () => (state.snapshot?.scanning ? "Listening on the network…" : "Start a scan to discover devices.");

/** A table with sortable headers, grouped by the section's `groupBy` column if it has one. */
function tableHtml(table, rows, section) {
  const sort = state.sort[table.id];
  const head = table.columns
    .map((c) => {
      const cls = sort?.column === c ? `sorted${sort.desc ? " desc" : ""}` : "";
      return `<th class="${cls}" data-column="${escapeHtml(c)}">${escapeHtml(c)}</th>`;
    })
    .join("");
  const mono = table.columns.map(isMonoColumn);
  const hasLinks = table.rows.some((r) => r.links.length);
  const rowHtml = (r) => {
    const key = rowKey(r);
    const classes = [r.highlight && "highlight", state.selected?.key === key && "selected"].filter(Boolean).join(" ");
    const cells = r.cells
      .map((c, i) => `<td class="${cellClass(table.columns[i], c, mono[i])}" title="${escapeHtml(c)}">${escapeHtml(c)}</td>`)
      .join("");
    const actions = hasLinks ? `<td class="actions">${linkButtons(r.links, true)}</td>` : "";
    return `<tr class="${classes}" data-key="${escapeHtml(key)}">${cells}${actions}</tr>`;
  };
  // Columns share the window in fixed proportions, and scroll sideways once it gets too narrow for them.
  const widths = [...table.columns.map(columnWidth), ...(hasLinks ? [ACTIONS_WIDTH] : [])];
  const total = widths.reduce((sum, w) => sum + w, 0);
  const cols = widths.map((w) => `<col style="width: ${(100 * w) / total}%">`).join("");
  const span = widths.length;
  const grouped = section?.groupBy && table.columns.includes(section.groupBy);
  const body = grouped ? groupedRows(table, rows, section, span, rowHtml) : rows.map(rowHtml).join("");
  const actionsHead = hasLinks ? "<th>Open</th>" : "";
  return `<table class="table" data-table="${table.id}" style="min-width: ${total}px"><colgroup>${cols}</colgroup><thead><tr>${head}${actionsHead}</tr></thead><tbody>${body}</tbody></table>`;
}

/** Rows under one expandable header per value of the section's `groupBy` column. */
function groupedRows(table, rows, { groupBy, groupLabel }, span, rowHtml) {
  const at = table.columns.indexOf(groupBy);
  const label = table.columns.indexOf(groupLabel);
  const groups = new Map();
  for (const row of rows) groups.set(row.cells[at], [...(groups.get(row.cells[at]) ?? []), row]);
  const searching = !!ui.filter.value.trim();
  const collator = new Intl.Collator(undefined, { numeric: true });
  return [...groups]
    .sort(([a], [b]) => collator.compare(a, b))
    .map(([value, members]) => {
      const key = `${table.id}\u0001${value}`;
      const open = searching || state.openGroups.has(key);
      const names = [...new Set(members.map((r) => r.cells[label]).filter(Boolean))].join(", ");
      const header = `<tr class="group-row${open ? " open" : ""}" data-group="${escapeHtml(key)}">
        <td class="group-value">${ICONS.chevron}<span class="mono">${escapeHtml(value || `No ${groupBy.toLowerCase()}`)}</span></td>
        <td colspan="2"><div class="group-label"><span title="${escapeHtml(names)}">${escapeHtml(names)}</span><span class="group-count">${members.length}</span></div></td>
        <td colspan="${span - 3}">${groupLinks(members.flatMap((r) => r.links))}</td>
      </tr>`;
      return header + (open ? members.map(rowHtml).join("") : "");
    })
    .join("");
}

function cellClass(column, value, mono) {
  if (column === "Severity") return `severity ${value.toLowerCase()}`;
  if (column === "Status" && /^(Online|Offline)$/.test(value)) return `status ${value.toLowerCase()}`;
  return mono ? "mono" : "";
}

/** Buttons that open a web interface, SSH terminal or VNC viewer, each naming its port. */
function linkButtons(links, compact = false) {
  return links
    .map((l) => {
      const { name, icon } = linkKind(l.url);
      const port = l.url.match(/:(\d+)$/)?.[1] ?? "";
      const text = compact ? `${name} ${port}` : escapeHtml(port ? `${l.label} (port ${port})` : l.label);
      return `<button class="link-button" data-url="${escapeHtml(l.url)}" title="${escapeHtml(l.label)} — ${escapeHtml(l.url)}">${ICONS[icon]}${text}</button>`;
    })
    .join("");
}

/** The buttons of a whole group, with a fixed place for each kind so they line up from row to row. */
function groupLinks(links) {
  const slots = ["SSH", "VNC", "Web"].map((name) => {
    const buttons = linkButtons(links.filter((l) => linkKind(l.url).name === name), true);
    return `<span class="link-slot">${buttons}</span>`;
  });
  return `<div class="group-links">${slots.join("")}</div>`;
}

document.addEventListener("click", (e) => {
  const button = e.target.closest(".link-button");
  if (button) {
    e.stopPropagation();
    openLink(button.dataset.url);
  }
}, true);

// ---------- Inspector ----------

function showInspector(table, row) {
  if (!row) return closeInspector();
  ui.inspector.hidden = false;
  const primary = sectionById(table.id)?.primary;
  ui.inspectorTitle.textContent = (primary ? cell(table, row, primary) : row.cells[0]) || table.title;
  ui.inspectorBody.innerHTML = table.columns
    .map((c, i) => `<dt>${escapeHtml(c)}</dt><dd class="${isMonoColumn(c) ? "mono" : ""}">${escapeHtml(row.cells[i] || "—")}</dd>`)
    .join("");
  const device = deviceOf(table, row);
  const analyze = device
    ? `<button class="action-button" data-analyze="${escapeHtml(JSON.stringify(device))}" title="Record and decode this device's packets">${ICONS.protocols}Analyze Packets</button>`
    : "";
  if (analyze || row.links.length) {
    ui.inspectorBody.insertAdjacentHTML("afterbegin", `<div class="inspector-actions">${analyze}${linkButtons(row.links)}</div>`);
  }
}

ui.inspectorBody.addEventListener("click", (e) => {
  const button = e.target.closest("[data-analyze]");
  if (button) analyze(JSON.parse(button.dataset.analyze));
});

function closeInspector() {
  ui.inspector.hidden = true;
  state.selected = null;
}

// ---------- Events ----------

ui.view.addEventListener("click", (e) => {
  const table = tableById(e.target.closest("table[data-table]")?.dataset.table);
  if (!table) return;
  const th = e.target.closest("th[data-column]");
  if (th) {
    const column = th.dataset.column;
    const current = state.sort[table.id];
    state.sort[table.id] = { column, desc: current?.column === column && !current.desc };
    return render();
  }
  const group = e.target.closest("tr[data-group]")?.dataset.group;
  if (group) {
    if (!state.openGroups.delete(group)) state.openGroups.add(group);
    return render();
  }
  const tr = e.target.closest("tr[data-key]");
  if (!tr) return;
  // A click shows a row's details; a double click on a device opens its packets.
  // The click count is used rather than a dblclick event, because the table may
  // be redrawn between the two clicks.
  if (e.detail === 2 && DEVICE_TABLES.includes(table.id)) {
    const row = table.rows.find((r) => rowKey(r) === tr.dataset.key);
    const device = row && deviceOf(table, row);
    if (device) return analyze(device);
  }
  state.selected = { table: table.id, key: tr.dataset.key };
  render();
});

$("inspector-close").addEventListener("click", () => {
  closeInspector();
  render();
});

ui.filter.addEventListener("input", render);

ui.scan.addEventListener("click", async () => {
  try {
    if (state.snapshot?.scanning) {
      await invoke("stop_scan");
    } else {
      const options = { activeProbing: ui.optActive.checked, snmpCommunity: ui.optCommunity.value || "public" };
      await invoke("start_scan", { interface: ui.iface.value, options });
    }
  } catch (err) {
    showToast(String(err));
  }
  await refresh();
});

$("clear").addEventListener("click", async () => {
  await invoke("clear_results");
  closeInspector();
  await refresh();
});

$("settings").addEventListener("click", () => {
  ui.options.showModal();
  loadApps();
});

// ---------- DHCP server ----------

const ipToInt = (ip) => ip.split(".").reduce((n, o) => n * 256 + Number(o), 0);
const intToIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
const isIp = (ip) => /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split(".").every((o) => Number(o) <= 255);

/** Suggests a pool inside the server's subnet, clear of the server address. */
function suggestPool() {
  if (!isIp(ui.dhcpServer.value)) return;
  const prefix = Number(ui.dhcpPrefix.value);
  const size = 2 ** (32 - prefix);
  const network = Math.floor(ipToInt(ui.dhcpServer.value) / size) * size;
  const offset = size > 512 ? 100 : Math.max(2, Math.floor(size / 4));
  const start = network + offset;
  const end = Math.min(network + size - 2, start + Math.min(150, size / 2));
  ui.dhcpStart.value = intToIp(start);
  ui.dhcpEnd.value = intToIp(end);
}

function fillDhcpFromInterface() {
  const iface = state.interfaces?.find((i) => i.name === ui.dhcpIface.value);
  if (!iface) return;
  ui.dhcpServer.value = iface.ipv4;
  ui.dhcpPrefix.value = String(Math.min(Math.max(iface.prefix, 8), 30));
  suggestPool();
}

ui.dhcpPrefix.innerHTML = Array.from({ length: 23 }, (_, i) => 30 - i)
  .map((p) => `<option value="${p}">/${p} — ${intToIp((2 ** 32 - 2 ** (32 - p)))} (${(2 ** (32 - p) - 2).toLocaleString()} hosts)</option>`)
  .join("");

function renderDhcpPage() {
  ui.title.textContent = "DHCP Server";
  ui.subtitle.textContent = state.snapshot?.dhcp ? "Running" : "";
  if (!ui.view.contains(ui.dhcpPage)) {
    ui.view.replaceChildren(ui.dhcpPage);
    ui.dhcpPage.hidden = false;
    if (!state.snapshot?.dhcp && !ui.dhcpServer.value) {
      ui.dhcpIface.value = ui.iface.value;
      fillDhcpFromInterface();
    }
  }
  renderDhcpDevices();
}

/** Every device on the server's network, or on the scanned one while the server is stopped. */
function renderDhcpDevices() {
  const table = tableById("dhcp-network");
  const rows = table ? visibleRows(table) : [];
  ui.dhcpDevicesCount.textContent = rows.length ? `${rows.length} devices` : "";
  if (!rows.length) {
    const hint = state.snapshot?.scanning || state.snapshot?.dhcp ? scanHint() : "Start a scan or the server to see the devices on this network.";
    ui.dhcpDevices.innerHTML = `<div class="card-empty">${escapeHtml(hint)}</div>`;
    return;
  }
  ui.dhcpDevices.innerHTML = tableHtml(table, rows);
  if (state.selected?.table === table.id) showInspector(table, rows.find((r) => rowKey(r) === state.selected.key));
}

ui.dhcpIface.addEventListener("change", fillDhcpFromInterface);
ui.dhcpPrefix.addEventListener("change", suggestPool);
ui.dhcpServer.addEventListener("change", suggestPool);

ui.dhcpToggle.addEventListener("click", async (e) => {
  e.preventDefault();
  try {
    if (state.snapshot?.dhcp) {
      await invoke("stop_dhcp");
    } else {
      const optional = (el) => (el.value.trim() ? el.value.trim() : null);
      const config = {
        interface: ui.dhcpIface.value,
        serverIp: ui.dhcpServer.value.trim(),
        prefix: Number(ui.dhcpPrefix.value),
        poolStart: ui.dhcpStart.value.trim(),
        poolEnd: ui.dhcpEnd.value.trim(),
        router: optional(ui.dhcpRouter),
        dns: optional(ui.dhcpDns),
        leaseMinutes: Number(ui.dhcpLease.value) || 60,
      };
      const invalid = ["serverIp", "poolStart", "poolEnd", "router", "dns"].find((k) => config[k] !== null && !isIp(config[k]));
      if (invalid) throw new Error(`${invalid.replace(/([A-Z])/g, " $1").toLowerCase()} is not a valid IPv4 address`);
      await invoke("start_dhcp", { config });
    }
    await refresh();
  } catch (err) {
    ui.dhcpStatus.textContent = String(err.message ?? err);
    ui.dhcpStatus.classList.add("error");
  }
});

function updateDhcp() {
  const running = state.snapshot?.dhcp;
  ui.dhcpToggle.textContent = running ? "Stop Server" : "Start Server";
  ui.dhcpToggle.classList.toggle("primary", !running);
  ui.dhcpToggle.classList.toggle("destructive", !!running);
  for (const el of ui.dhcpPage.querySelectorAll("input, select")) el.disabled = !!running;
  if (running) {
    ui.dhcpStatus.classList.remove("error");
    ui.dhcpStatus.textContent = `Serving ${running.poolStart} – ${running.poolEnd} on ${running.interface}`;
  } else if (!ui.dhcpStatus.classList.contains("error")) {
    ui.dhcpStatus.textContent = "Stopped";
  }
}

function showToast(message, kind = "error") {
  const toast = $("toast");
  toast.textContent = message;
  toast.className = `toast ${kind}`;
  toast.hidden = false;
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => (toast.hidden = true), 5000);
}

// ---------- Polling ----------

function formatElapsed(secs) {
  const h = Math.floor(secs / 3600);
  const m = String(Math.floor(secs / 60) % 60).padStart(2, "0");
  const s = String(secs % 60).padStart(2, "0");
  return h ? `${h}:${m}:${s}` : `${m}:${s}`;
}

async function loadInterfaces() {
  state.interfaces = await invoke("interfaces");
  const options = state.interfaces.length
    ? state.interfaces.map((i) => `<option value="${escapeHtml(i.name)}">${escapeHtml(i.label)}</option>`).join("")
    : `<option value="">No network interfaces</option>`;
  for (const select of [ui.iface, ui.dhcpIface]) {
    const previous = select.value;
    select.innerHTML = options;
    if (state.interfaces.some((i) => i.name === previous)) select.value = previous;
  }
  updateToolbar();
}

// Adapters come and go (cables, USB adapters, DHCP leases): re-read them on open.
ui.iface.addEventListener("mousedown", loadInterfaces);
ui.iface.addEventListener("focus", loadInterfaces);

async function refresh() {
  [state.snapshot] = await Promise.all([invoke("snapshot"), pollTools(), pollAnalyzer()]);
  if (state.snapshot.interface) ui.iface.value = state.snapshot.interface.name;
  // Avoid re-rendering under the pointer while the user is selecting text.
  if (!window.getSelection()?.toString()) render();
}

document.body.classList.toggle("platform-macos", navigator.userAgent.includes("Mac"));
initApps({ invoke, toast: showToast });
initTools({ invoke, escapeHtml, toast: showToast, view: ui.view });
initAnalyzer({ invoke, escapeHtml, view: ui.view, snapshot: () => state.snapshot, back: () => selectSection(state.returnTo) });
await loadInterfaces();
await refresh();
setInterval(() => !document.hidden && refresh(), POLL_MS);
