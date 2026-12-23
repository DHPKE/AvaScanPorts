// The overview: problems first, then timing and traffic, then what was found.

import { COUNTS, ICONS, cell } from "./sections.js";
import { count, escapeHtml, patch } from "./dom.js";
import { amount } from "./table.js";

const SEVERITIES = ["Error", "Warning", "Info"];
const MAX_ISSUES = 6;
const MAX_LINES = 8;

/** Problems that need attention, of all issues listed. */
export const problems = (issues) => issues?.rows.filter((r) => cell(issues, r, "Severity") !== "Info") ?? [];

/** Whether a scan has looked at the network since the results were cleared. */
const hasScanned = (snapshot) => snapshot.scanning || snapshot.tables.some((t) => t.id === "hosts" && t.rows.length);

export const captureProblem = (status) => (status.startsWith("Unavailable") ? status.replace(/^Unavailable:? ?/, "") : null);

export function drawOverview(view, snapshot) {
  const table = (id) => snapshot.tables.find((t) => t.id === id) ?? { columns: [], rows: [] };
  const missing = captureProblem(snapshot.captureStatus);
  const banner = missing
    ? `<div class="banner">${ICONS.issues}<span>Packet capture is unavailable: ${escapeHtml(missing)}. VLAN, multicast, LLDP and protocol analysis need it.</span></div>`
    : "";
  patch(
    view,
    `<div class="overview" data-key="overview">${banner}
      ${issuesCard(table("issues"), snapshot)}
      <div class="cards">${timingCard(table("ptp"), table("hosts"))}${protocolCard(table("protocols"))}${activityCard(table("events"))}</div>
      <div class="counts">${COUNTS.map((c) => countHtml(c, table(c.id))).join("")}</div>
    </div>`,
  );
}

/** A card whose title opens its section. `lines` are its rows, or it says `empty`. */
function card(section, title, lines, empty, extra = "") {
  return `<section class="card">
    <h2><button class="card-title" data-section="${section}">${title}${extra}${ICONS.chevron}</button></h2>
    ${lines.join("") || `<div class="card-empty">${escapeHtml(empty)}</div>`}
  </section>`;
}

function issuesCard(table, snapshot) {
  const rank = (r) => SEVERITIES.indexOf(cell(table, r, "Severity"));
  const found = problems(table);
  const worst = found.some((r) => rank(r) === 0) ? "error" : "warning";
  const lines = [...table.rows]
    .sort((a, b) => rank(a) - rank(b))
    .slice(0, MAX_ISSUES)
    .map((r) => {
      const severity = cell(table, r, "Severity");
      return `<div class="list-row">
        <span class="dotted ${severity.toLowerCase()} issue-level">${escapeHtml(severity)}</span>
        <span class="primary-text">${escapeHtml(cell(table, r, "Problem"))}</span>
        <span class="secondary-text">${escapeHtml(cell(table, r, "Subject"))}</span>
      </div>`;
    });
  const empty = !hasScanned(snapshot)
    ? "Not checked yet. Start a scan to look for problems."
    : captureProblem(snapshot.captureStatus)
      ? "No problems found so far. The checks for loops, spanning tree and IGMP need packet capture."
      : "No problems found";
  return card("issues", "Issues", lines, empty, found.length ? `<span class="badge ${worst}">${found.length}</span>` : "");
}

function timingCard(ptp, hosts) {
  const lines = ptp.rows
    .filter((r) => r.highlight)
    .map((r) => {
      const ip = cell(ptp, r, "IP Address");
      const id = cell(ptp, r, "Clock ID");
      const host = hosts.rows.find((h) => ip && cell(hosts, h, "IP Address") === ip);
      const name = (host && cell(hosts, host, "Name")) || ip || id;
      const facts = [cell(ptp, r, "Version"), `domain ${cell(ptp, r, "Domain")}`, `class ${cell(ptp, r, "Class")}`];
      return `<div class="list-row" title="Clock ID ${escapeHtml(id)}">
        <span class="primary-text">${escapeHtml(name)}</span>
        <span class="secondary-text">${escapeHtml((name === ip ? facts : [ip, ...facts]).filter(Boolean).join(" · "))}</span>
      </div>`;
    });
  return card("ptp", "PTP Grandmasters", lines, "No grandmaster seen yet");
}

function protocolCard(table) {
  const rated = table.rows.map((r) => ({ r, rate: amount(cell(table, r, "Rate")) ?? 0 })).sort((a, b) => b.rate - a.rate);
  const top = rated[0]?.rate || 1;
  const lines = rated.slice(0, MAX_LINES).map(
    ({ r, rate }) => `<div class="list-row">
      <span class="primary-text">${escapeHtml(cell(table, r, "Protocol"))}</span>
      <span class="secondary-text amount">${escapeHtml(cell(table, r, "Rate"))}</span>
      <span class="bar"><span style="width: ${((100 * rate) / top).toFixed(1)}%"></span></span>
    </div>`,
  );
  return card("protocols", "Top Protocols", lines, "No traffic captured yet");
}

function activityCard(table) {
  const lines = table.rows.slice(0, MAX_LINES).map(
    (r) => `<div class="list-row">
      <span class="primary-text" title="${escapeHtml(cell(table, r, "Message"))}">${escapeHtml(cell(table, r, "Message"))}</span>
      <span class="secondary-text">${escapeHtml(cell(table, r, "Time"))}</span>
    </div>`,
  );
  return card("events", "Recent Activity", lines, "Start a scan to discover devices");
}

function countHtml({ id, title, counts }, table) {
  const n = counts ? table.rows.filter((r) => counts(table, r)).length : table.rows.length;
  return `<button class="count${n ? "" : " none"}" data-section="${id}" aria-label="${count(n, title, title)}">
    ${ICONS[id]}<span class="count-label">${title}</span><span class="count-value">${n}</span>
  </button>`;
}
