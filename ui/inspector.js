// The details panel: every column of the selected row, and what can be done with it.

import { ICONS, cell, isMonoColumn, layoutOf, previewOf, streamOf } from "./sections.js";
import { escapeHtml, isIp, patch } from "./dom.js";
import { canPreview } from "./player.js";
import { linkButtons } from "./table.js";
import { TOOLS } from "./tools.js";

/** Columns that may hold the address of a device, in order of preference. */
const ADDRESS_COLUMNS = ["IP Address", "Address", "Mgmt Address"];
const NAME_COLUMNS = ["Hostname", "Device", "Name", "Label", "System Name"];
/** Clients that take a device's address. */
const CLIENTS = Object.keys(TOOLS).filter((kind) => TOOLS[kind].setting === "host");
const MAX_RELATED = 8;

/** The device a table row describes, if the row names an IPv4 address. */
export function deviceOf(table, row) {
  const values = (columns) => columns.map((c) => cell(table, row, c));
  const ip = values(ADDRESS_COLUMNS).find(isIp);
  return ip ? { ip, name: values(NAME_COLUMNS).find(Boolean) ?? "" } : null;
}

/** The devices an issue names, by IP or MAC address. */
function devicesNamedIn(issues, row, hosts) {
  const words = new Set(`${cell(issues, row, "Subject")} ${cell(issues, row, "Details")}`.split(/[\s,()·]+/).filter(Boolean));
  return hosts.rows.filter((h) => words.has(cell(hosts, h, "IP Address")) || words.has(cell(hosts, h, "MAC Address"))).slice(0, MAX_RELATED);
}

/** Fills the panel with `row`; `gone` rows are no longer listed. */
export function drawInspector({ title, body }, table, row, { gone, hosts }) {
  title.textContent = cell(table, row, layoutOf(table).primary) || row.cells[0] || table.title;
  const device = deviceOf(table, row);
  const stream = streamOf(table, row);
  const actions = [
    canPreview(previewOf(table, row)?.kind) && `<button class="action-button" data-action="preview" title="Watch this stream">${ICONS.play}Preview</button>`,
    device && `<button class="action-button" data-action="analyze" title="Record and decode this device's packets">${ICONS.protocols}Analyze Packets</button>`,
    linkButtons(row.links),
    device && clientMenu(),
    stream?.address && `<button class="action-button" data-action="check-stream" title="Open the check with this address">Check Stream</button>`,
    stream?.saved && `<button class="action-button" data-action="remove-stream" title="Stop checking this stream">Remove</button>`,
    `<button class="action-button" data-action="copy" title="Copy this row">Copy</button>`,
  ];
  const related = table.id === "issues" && hosts ? devicesNamedIn(table, row, hosts) : [];
  const relatedButtons = related.map((h) => {
    const name = cell(hosts, h, "Name") || cell(hosts, h, "IP Address");
    return `<button class="link-button" data-action="show-host" data-host="${escapeHtml(h.key)}">${ICONS.hosts}Show ${escapeHtml(name)}</button>`;
  });
  const values = table.columns.map(
    (c, i) => `<dt>${escapeHtml(c)}</dt><dd class="${isMonoColumn(c) ? "mono" : ""}">${escapeHtml(row.cells[i] || "—")}</dd>`,
  );
  patch(
    body,
    `<div id="inspector-actions" class="inspector-actions">${actions.filter(Boolean).join("")}${relatedButtons.join("")}</div>
    ${gone ? `<p id="inspector-gone" class="footnote">No longer listed. These are the last known values.</p>` : ""}
    <dl id="inspector-values">${values.join("")}</dl>`,
  );
}

/** A menu that opens a test client with the device's address filled in. */
const clientMenu = () => `<select class="action-button" data-action="client" aria-label="Open in a test client">
    <option value="">Open in…</option>
    ${CLIENTS.map((kind) => `<option value="${kind}">${TOOLS[kind].title}</option>`).join("")}
  </select>`;

/** A row as text to paste: one "Column: value" line per filled cell. */
export const rowText = (table, row) =>
  table.columns
    .map((c, i) => (row.cells[i] ? `${c}: ${row.cells[i]}` : ""))
    .filter(Boolean)
    .join("\n");
