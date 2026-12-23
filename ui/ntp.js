// NTP client: the servers it knows, with their clocks running between answers.

import { escapeHtml, isIp, patch } from "./dom.js";

const KIND = "ntp-client";
const TICK_MS = 200;

const STATUS = {
  asking: "Asking…",
  ok: "Synchronized",
  unsynchronized: "Not synchronized",
  silent: "No answer",
};
const COLUMNS = [
  ["Server", 150],
  ["IP Address", 120],
  ["Local Time", 150],
  ["UTC", 80],
  ["Offset", 90, "amount"],
  ["Round Trip", 95, "amount"],
  ["Stratum", 75, "amount"],
  ["Reference", 115],
  ["Status", 130],
];

let env; // { invoke, view, deviceName }
let servers = [];
let askedAt = 0; // when `servers` was fetched, on the page's own steady clock
let asking = false;
let searching = false; // the client runs

export function initNtp(environment) {
  env = environment;
}

/** The table of servers, filled in by `updateNtp`. */
export function ntpPanel() {
  return `<div id="ntp-servers" class="server-table" tabindex="0" role="region" aria-label="NTP servers"></div>`;
}

/** Keeps the clocks running while the page is open. */
export function wireNtp(page) {
  const box = page.querySelector("#ntp-servers");
  const timer = setInterval(() => (box.isConnected ? draw(box) : clearInterval(timer)), TICK_MS);
  draw(box);
}

/** Fetches the servers while the client runs. */
export async function updateNtp(running) {
  searching = running;
  if (!running) servers = [];
  if (!running || asking) return;
  asking = true;
  try {
    const found = await env.invoke("tool_request", { kind: KIND, request: null });
    [servers, askedAt] = [found, performance.now()];
  } catch {
    servers = []; // stopped in the meantime
  } finally {
    asking = false;
  }
}

function draw(box) {
  const total = COLUMNS.reduce((sum, [, width]) => sum + width, 0);
  const heads = COLUMNS.map(([title, , classes = ""]) => `<th scope="col" class="${classes}">${title}</th>`).join("");
  const widths = COLUMNS.map(([, width]) => `<col style="width: ${(100 * width) / total}%">`).join("");
  patch(
    box,
    `<table class="table" style="min-width: ${total}px"><colgroup>${widths}</colgroup><thead><tr>${heads}</tr></thead>
      <tbody>${servers.map(rowHtml).join("")}</tbody></table>
    ${servers.length ? "" : `<p class="footnote server-empty">${searching ? "Searching for servers…" : "Press Start to search for servers."}</p>`}`,
  );
}

function rowHtml(server) {
  const { address, name, status, refusal, time, offset, roundTrip, stratum, reference } = server;
  const known = status === "ok" || status === "unsynchronized";
  const now = known && new Date(time + performance.now() - askedAt);
  const cells = [
    name && !isIp(name) ? name : env.deviceName(address),
    address,
    known ? localTime(now) : "",
    known ? now.toISOString().slice(11, 19) : "",
    known ? duration(offset, true) : "",
    known ? duration(roundTrip) : "",
    known ? stratum : "",
    reference ?? "",
    STATUS[status] ?? `Refuses (${refusal})`,
  ];
  const html = cells.map((cell, i) => `<td class="${COLUMNS[i][2] ?? ""}" title="${escapeHtml(cell)}">${escapeHtml(cell)}</td>`);
  return `<tr data-key="${address}" class="${status === "ok" ? "" : "unsure"}">${html.join("")}</tr>`;
}

const localTime = (date) => date.toLocaleString([], { dateStyle: "short", timeStyle: "medium", hour12: false });

/** Milliseconds in a readable unit, with a plus sign where the direction matters. */
function duration(ms, signed = false) {
  const inSeconds = Math.abs(ms) >= 1000;
  const [value, digits] = inSeconds ? [ms / 1000, 1] : [ms, 2];
  const number = value.toLocaleString("en", {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
    signDisplay: signed ? "exceptZero" : "auto",
  });
  return `${number} ${inSeconds ? "s" : "ms"}`;
}
