// The DHCP server page: its settings, checked field by field, and the devices
// on its network. The page is part of index.html, so it keeps what was typed.

import { isIp } from "./dom.js";

const $ = (id) => document.getElementById(id);
const ui = {
  page: $("dhcp-page"),
  iface: $("dhcp-interface"),
  server: $("dhcp-server-ip"),
  prefix: $("dhcp-prefix"),
  start: $("dhcp-pool-start"),
  end: $("dhcp-pool-end"),
  router: $("dhcp-router"),
  dns: $("dhcp-dns"),
  lease: $("dhcp-lease"),
  toggle: $("dhcp-toggle"),
  status: $("dhcp-status"),
  warning: $("dhcp-warning"),
  warningText: $("dhcp-warning-text"),
};
const MAX_LEASE_MINUTES = 60 * 24 * 365;

let env; // { invoke, attempt, snapshot, interfaces, refresh }
let filledIp = ""; // the interface address last put into the server field
let poolTyped = false; // a pool the user typed is never replaced by a suggestion

const ipToInt = (ip) => ip.split(".").reduce((n, o) => n * 256 + Number(o), 0);
const intToIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
const running = () => env.snapshot()?.dhcp;
const chosenInterface = () => env.interfaces().find((i) => i.name === ui.iface.value);

/** First and last address of the server's subnet. */
function subnet() {
  const size = 2 ** (32 - Number(ui.prefix.value));
  const network = Math.floor(ipToInt(ui.server.value.trim()) / size) * size;
  return { network, broadcast: network + size - 1, size };
}

/** Suggests a pool inside the server's subnet, clear of the server address. */
function suggestPool() {
  if (poolTyped || !isIp(ui.server.value.trim())) return;
  const { network, broadcast, size } = subnet();
  const start = network + (size > 512 ? 100 : Math.max(2, Math.floor(size / 4)));
  ui.start.value = intToIp(start);
  ui.end.value = intToIp(Math.min(broadcast - 1, start + Math.min(150, size / 2)));
}

function fillFromInterface() {
  poolTyped = false;
  fillAddress();
}

/** Puts the address and subnet of the chosen interface into the form. */
function fillAddress() {
  const iface = chosenInterface();
  if (!iface) return;
  ui.server.value = filledIp = iface.ipv4;
  ui.prefix.value = String(Math.min(Math.max(iface.prefix, 8), 30));
  suggestPool();
}

/** Follows the interface to a new address, unless the user typed another one. */
function followInterface() {
  const iface = chosenInterface();
  if (iface && filledIp && ui.server.value === filledIp && iface.ipv4 !== filledIp) fillAddress();
}

/** What is wrong with a field, or nothing. */
function errorOf(field) {
  const value = field.value.trim();
  const optional = field === ui.router || field === ui.dns;
  if (field === ui.lease) {
    const minutes = Number(value);
    return Number.isInteger(minutes) && minutes >= 1 && minutes <= MAX_LEASE_MINUTES ? "" : "Enter whole minutes, 1 or more";
  }
  if (!value && optional) return "";
  if (!isIp(value)) return "Enter an IPv4 address, such as 192.168.10.1";
  if ((field === ui.start || field === ui.end) && isIp(ui.server.value.trim())) {
    const { network, broadcast } = subnet();
    const address = ipToInt(value);
    if (address <= network || address >= broadcast) return `Outside the subnet ${intToIp(network + 1)} – ${intToIp(broadcast - 1)}`;
    if (field === ui.end && isIp(ui.start.value.trim()) && address < ipToInt(ui.start.value.trim())) return "Comes before the start of the pool";
  }
  return "";
}

const FIELDS = [ui.server, ui.start, ui.end, ui.router, ui.dns, ui.lease];

/** Marks each field with its error; the pool's two fields share a line. True when all are fine. */
function check() {
  const lines = new Map();
  for (const field of FIELDS) {
    const error = errorOf(field);
    const line = $(field.getAttribute("aria-describedby"));
    field.setAttribute("aria-invalid", String(!!error));
    lines.set(line, lines.get(line) || error);
  }
  for (const [line, error] of lines) line.textContent = error;
  return [...lines.values()].every((error) => !error);
}

/** Other DHCP servers that answered on this network. */
const otherServers = () => (env.snapshot()?.dhcpServers ?? []).filter((ip) => ip !== ui.server.value.trim());

/** Starts the server, unless another one answers and the user has not said to go ahead. */
async function start({ anyway = false } = {}) {
  if (!check()) {
    FIELDS.find((f) => f.getAttribute("aria-invalid") === "true")?.focus();
    return;
  }
  const others = otherServers();
  ui.warning.hidden = anyway || !others.length;
  if (!ui.warning.hidden) {
    ui.warningText.textContent = `${others.join(", ")} already answers DHCP here. Two servers can give devices conflicting addresses.`;
    $("dhcp-cancel").focus();
    return;
  }
  const optional = (field) => field.value.trim() || null;
  const config = {
    interface: ui.iface.value,
    serverIp: ui.server.value.trim(),
    prefix: Number(ui.prefix.value),
    poolStart: ui.start.value.trim(),
    poolEnd: ui.end.value.trim(),
    router: optional(ui.router),
    dns: optional(ui.dns),
    leaseMinutes: Number(ui.lease.value),
  };
  await env.attempt(() => env.invoke("start_dhcp", { config }));
  await env.refresh();
}

export function initDhcp(environment) {
  env = environment;
  ui.prefix.innerHTML = Array.from({ length: 23 }, (_, i) => 30 - i)
    .map((p) => `<option value="${p}">/${p}: ${intToIp(2 ** 32 - 2 ** (32 - p))} (${(2 ** (32 - p) - 2).toLocaleString("en")} hosts)</option>`)
    .join("");
  ui.iface.addEventListener("change", fillFromInterface);
  ui.prefix.addEventListener("change", suggestPool);
  ui.server.addEventListener("change", suggestPool);
  for (const field of [ui.start, ui.end]) field.addEventListener("input", () => (poolTyped = true));
  ui.page.addEventListener("change", check);
  // While typing, an error goes away as soon as it is fixed; a new one waits until the field is left.
  ui.page.addEventListener("input", (e) => e.target.getAttribute("aria-invalid") === "true" && check());
  ui.toggle.addEventListener("click", async () => {
    if (!running()) return start();
    await env.attempt(() => env.invoke("stop_dhcp"));
    await env.refresh();
  });
  $("dhcp-anyway").addEventListener("click", () => start({ anyway: true }));
  $("dhcp-cancel").addEventListener("click", () => {
    ui.warning.hidden = true;
    ui.toggle.focus();
  });
}

/** Puts the page into `view` if it is not there yet. */
export function showDhcpPage(view, scanInterface) {
  if (view.contains(ui.page)) return;
  view.replaceChildren(ui.page);
  ui.page.hidden = false;
  if (!running() && !ui.server.value) {
    ui.iface.value = scanInterface;
    fillFromInterface();
  }
}

/** Shows whether the server runs; its settings are locked while it does. */
export function updateDhcp() {
  const config = running();
  ui.toggle.textContent = config ? "Stop Server" : "Start Server";
  ui.toggle.classList.toggle("primary", !config);
  ui.toggle.classList.toggle("destructive", !!config);
  if (config) ui.warning.hidden = true;
  else followInterface();
  for (const field of ui.page.querySelectorAll(".form-grid :is(input, select)")) field.disabled = !!config;
  ui.status.textContent = config ? `Serving ${config.poolStart} – ${config.poolEnd} on ${config.interface}` : "Stopped";
}
