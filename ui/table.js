// Tables: order, filter and group the rows of an engine table, and draw the
// part of them in view. Drawing goes through `patch`, so rows stay the same
// elements while their data changes.

import { ICONS, OPEN, columnWidth, isAmountColumn, isMonoColumn, isStateColumn, layoutOf, shownColumns } from "./sections.js";
import { count, escapeHtml, patch } from "./dom.js";
import { linkKind } from "./apps.js";

/** Rows drawn above and below the part in view. */
const OVERSCAN = 15;

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const UNITS = {
  "b/s": 1, "kb/s": 1e3, "Mb/s": 1e6, "Gb/s": 1e9,
  B: 1, kB: 1e3, MB: 1e6, GB: 1e9,
  ns: 1e-9, "µs": 1e-6, ms: 1e-3, s: 1, m: 60, h: 3600, d: 86400,
  "%": 1, BPM: 1,
};
const AMOUNT = /^(-?[\d,]+(?:\.\d+)?) ?([a-zµ%/]+)?$/i;

/** The amount a cell stands for in base units, such as 122400 for "122.4 kb/s", or null for text. */
export function amount(text) {
  const parts = text.replace(/ ago$/, "").split(/(?<=[dhm]) /);
  const values = parts.map((part) => {
    const [, digits, unit] = AMOUNT.exec(part) ?? [];
    const scale = unit ? UNITS[unit] : 1;
    return digits && scale ? Number(digits.replaceAll(",", "")) * scale : NaN;
  });
  const sum = values.reduce((a, b) => a + b, 0);
  return Number.isNaN(sum) ? null : sum;
}

function compare(a, b) {
  const [x, y] = [amount(a), amount(b)];
  return x !== null && y !== null ? x - y : collator.compare(a, b);
}

/** The rows matching `query`, sorted by `sort` ({ column, desc }) if there is one. */
export function matchingRows(table, query, sort) {
  const text = query.trim().toLowerCase();
  const rows = text ? table.rows.filter((r) => r.cells.some((c) => c.toLowerCase().includes(text))) : [...table.rows];
  const at = sort ? table.columns.indexOf(sort.column) : -1;
  if (at < 0) return rows;
  // Empty cells come last either way.
  return rows.sort((a, b) => {
    const [x, y] = [a.cells[at], b.cells[at]];
    if (!x || !y) return Number(!x) - Number(!y);
    return compare(x, y) * (sort.desc ? -1 : 1);
  });
}

/**
 * The lines of a table: its rows, or a header per group followed by the rows of
 * the groups that are open. Every line has a key: { key, row } or
 * { key, value, names, members, open }.
 */
export function linesOf(table, rows, { openGroups, searching, sort }) {
  const { groupBy, groupLabel } = layoutOf(table);
  if (!groupBy) return rows.map((row) => ({ key: row.key, row }));
  const at = table.columns.indexOf(groupBy);
  const label = table.columns.indexOf(groupLabel);
  const groups = new Map();
  for (const row of rows) {
    const members = groups.get(row.cells[at]);
    if (members) members.push(row);
    else groups.set(row.cells[at], [row]);
  }
  const entries = [...groups];
  if (!sort) entries.sort(([a], [b]) => collator.compare(a, b)); // else in the order of their first row
  return entries.flatMap(([value, members]) => {
    const key = `${table.id}\u0001${value}`;
    const open = searching || openGroups.has(key);
    const names = [...new Set(members.map((r) => r.cells[label]).filter(Boolean))].join(", ");
    const header = { key, value: value || `No ${groupBy.toLowerCase()}`, names, members, open };
    return open ? [header, ...members.map((row) => ({ key: row.key, row }))] : [header];
  });
}

const rowHeight = () => parseInt(getComputedStyle(document.documentElement).getPropertyValue("--row-height"), 10);

/** Which of `total` lines to draw for the part of `box` that `scroller` shows. */
export function linesInView(scroller, box, total, height) {
  const above = box ? scroller.getBoundingClientRect().top - box.getBoundingClientRect().top : 0;
  const first = Math.min(Math.max(0, Math.floor(above / height) - OVERSCAN), total);
  const last = Math.min(total, Math.ceil((above + scroller.clientHeight) / height) + OVERSCAN);
  return [first, Math.max(first, last)];
}

/** Stands in for lines that are not drawn, so scrolling keeps its length. */
export const spacer = (key, lines, height, columns) =>
  `<tr class="spacer" data-key="spacer-${key}" aria-hidden="true"><td colspan="${columns}" style="height: ${lines * height}px"></td></tr>`;

/** Draws `table` into `parent`, which scrolls inside `scroller`. */
export function drawTable(parent, scroller, table, lines, { sort, selected }) {
  const columns = shownColumns(table).map((title) => ({
    title,
    at: table.columns.indexOf(title),
    classes: [isMonoColumn(title) && "mono", isAmountColumn(title) && "amount", isStateColumn(title) && "state"].filter(Boolean),
  }));
  const height = rowHeight();
  const [first, last] = linesInView(scroller, parent.querySelector("table"), lines.length, height);
  const lineHtml = (line, i) => {
    const attributes = `id="line-${i}" data-key="${escapeHtml(line.key)}" aria-rowindex="${i + 2}" aria-selected="${line.key === selected}"`;
    return line.row ? rowHtml(line, i, columns, attributes) : groupHtml(line, columns, attributes);
  };
  const widths = columns.map((c) => columnWidth(c.title));
  const total = widths.reduce((sum, w) => sum + w, 0);
  const active = lines.findIndex((line) => line.key === selected);
  // Columns share the window in fixed proportions, and scroll sideways once it gets too narrow for them.
  patch(
    parent,
    `<table class="table" data-table="${table.id}" data-key="table-${table.id}" style="min-width: ${total}px" role="grid" tabindex="0"
      aria-label="${escapeHtml(table.title)}" aria-rowcount="${lines.length + 1}"${active >= first && active < last ? ` aria-activedescendant="line-${active}"` : ""}>
      <colgroup>${widths.map((w) => `<col style="width: ${(100 * w) / total}%">`).join("")}</colgroup>
      <thead><tr>${columns.map((c) => headHtml(c, sort)).join("")}</tr></thead>
      <tbody>${spacer("top", first, height, columns.length)}${lines
        .slice(first, last)
        .map((line, i) => lineHtml(line, first + i))
        .join("")}${spacer("end", lines.length - last, height, columns.length)}</tbody>
    </table>`,
  );
}

function headHtml({ title, classes }, sort) {
  if (title === OPEN) return `<th>${OPEN}</th>`;
  const sorted = sort?.column === title;
  const direction = sorted ? (sort.desc ? "descending" : "ascending") : "none";
  return `<th class="${classes.includes("amount") ? "amount" : ""}" aria-sort="${direction}">
    <button data-column="${escapeHtml(title)}" title="Sort by ${escapeHtml(title)}">${escapeHtml(title)}${sorted ? ICONS.sort : ""}</button>
  </th>`;
}

function rowHtml({ row }, i, columns, attributes) {
  const cells = columns
    .map(({ title, at, classes }) => {
      if (title === OPEN) return `<td>${linkButtons(row.links, { compact: true })}</td>`;
      const value = row.cells[at];
      const level = /^(Severity|Status)$/.test(title) && value ? ` dotted ${value.toLowerCase().split(" ")[0]}` : "";
      return `<td class="${classes.join(" ")}${level}" title="${escapeHtml(value)}">${escapeHtml(value)}</td>`;
    })
    .join("");
  const classes = [i % 2 && "alternate", row.highlight && "highlight"].filter(Boolean).join(" ");
  return `<tr class="${classes}" ${attributes}>${cells}</tr>`;
}

/** The header of a group: its value, names and size, and its links in the Open column. */
function groupHtml({ value, names, members, open }, columns, attributes) {
  const links = columns.findIndex((c) => c.title === OPEN);
  const label = `<div class="group-label"><span title="${escapeHtml(names)}">${escapeHtml(names)}</span><span class="group-count">${members.length}</span></div>`;
  const rest = columns.length - 1;
  const cells =
    links < 0
      ? `<td colspan="${rest}">${label}</td>`
      : `<td colspan="${links - 1}">${label}</td><td colspan="${rest - links + 1}">${groupLinks(members.flatMap((r) => r.links))}</td>`;
  return `<tr class="group-row${open ? " open" : ""}" data-group aria-expanded="${open}" ${attributes}>
    <td class="mono" title="${escapeHtml(value)}">${ICONS.chevron}${escapeHtml(value)}</td>${cells}
  </tr>`;
}

/** Buttons that open a web interface, SSH terminal or VNC viewer, each naming its port. */
export function linkButtons(links, { compact = false } = {}) {
  return links
    .map((l) => {
      const { name, icon } = linkKind(l.url);
      const port = l.url.match(/:(\d+)$/)?.[1] ?? "";
      const text = compact ? `${name} ${port}` : port ? `${l.label} (port ${port})` : l.label;
      // Rows are one stop for the keyboard; their links are also in the details.
      const skip = compact ? ' tabindex="-1"' : "";
      return `<button class="link-button" data-url="${escapeHtml(l.url)}" title="${escapeHtml(`${l.label}: ${l.url}`)}"${skip}>${ICONS[icon]}${escapeHtml(text)}</button>`;
    })
    .join("");
}

/** The buttons of a whole group, with a fixed place for each kind so they line up from row to row. */
function groupLinks(links) {
  const slots = ["SSH", "VNC", "Web"].map((name) => {
    const buttons = linkButtons(links.filter((l) => linkKind(l.url).name === name), { compact: true });
    return `<span class="link-slot">${buttons}</span>`;
  });
  return `<div class="group-links">${slots.join("")}</div>`;
}

/** Scrolls so that line `at` of the table is in view, below the header. */
export function revealLine(scroller, parent, at, height = rowHeight()) {
  const table = parent.querySelector("table");
  if (!table) return;
  const head = table.tHead.offsetHeight;
  const top = table.getBoundingClientRect().top - scroller.getBoundingClientRect().top + scroller.scrollTop + at * height;
  if (top < scroller.scrollTop) scroller.scrollTop = top;
  else if (top + head + height > scroller.scrollTop + scroller.clientHeight) scroller.scrollTop = top + head + height - scroller.clientHeight;
}

/** What the toolbar says about the rows, such as "5 devices · 8 of 20 items". */
export function describeRows(table, rows) {
  const { groupBy } = layoutOf(table);
  const groups = groupBy ? `${count(new Set(rows.map((r) => r.cells[table.columns.indexOf(groupBy)])).size, "device")} · ` : "";
  const items = rows.length === table.rows.length ? count(rows.length, "item") : `${rows.length} of ${count(table.rows.length, "item")}`;
  return groups + items;
}

/** The table as CSV, every column included. */
export function toCsv(table, rows) {
  const field = (text) => {
    // Names come from the network: a spreadsheet must not run one as a formula.
    const safe = /^[=+@\t\r]|^-(?![\d.])/.test(text) ? `'${text}` : text;
    return /[",\n\r]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
  };
  const columns = [...table.columns, ...(table.opens ? [OPEN] : [])];
  const records = rows.map((r) => [...r.cells, ...(table.opens ? [r.links.map((l) => l.url).join(" ")] : [])]);
  return [columns, ...records].map((record) => record.map(field).join(",")).join("\r\n") + "\r\n";
}
