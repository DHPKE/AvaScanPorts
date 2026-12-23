// OPC UA node tree: browses the server's address space from the Objects folder
// and edits variable values in place, typed as the variable's current value.
// Below it, a form reads, writes or subscribes to any variable the tree has found.

import { escapeHtml, patch } from "./dom.js";
import { ICONS } from "./sections.js";

const KIND = "opcua-client";
const REFRESH_MS = 2000;
const ROOT = "";
/** Values each integer type holds; 64-bit ones are checked by the client. */
const INTEGER_RANGES = {
  SByte: [-128, 127],
  Byte: [0, 255],
  Int16: [-32768, 32767],
  UInt16: [0, 65535],
  Int32: [-2147483648, 2147483647],
  UInt32: [0, 4294967295],
};
const ACTIONS = [
  ["read", "Read"],
  ["write", "Write"],
  ["subscribe", "Subscribe"],
];

let env; // { invoke, attempt, view }
const tree = {
  connected: false,
  children: new Map(), // node id -> child ids, once browsed
  nodes: new Map(), // node id -> { id, name, class, value?, dataType?, writable? }
  parents: new Map(), // node id -> parent id
  open: new Set(),
  loading: new Set(),
  refreshedAt: 0,
  current: null, // the node the arrow keys are at
};

export function initOpcua(environment) {
  env = environment;
}

const ask = (request) => env.invoke("tool_request", { kind: KIND, request });

/** The tree and its form, filled in by `updateOpcua`. */
export function opcuaPanel() {
  return `<div class="node-tree" role="treegrid" aria-label="Objects of the server">
    <div class="node-row node-head" role="row">${["Name", "Value", "Type", "Node ID"].map((c) => `<span role="columnheader">${c}</span>`).join("")}</div>
    <div id="node-rows" class="node-rows" role="rowgroup"></div>
  </div>
  <form id="node-form" class="send-bar command-form">
    <label>Action <select id="node-action" class="text-field">${ACTIONS.map(([v, t]) => `<option value="${v}">${t}</option>`).join("")}</select></label>
    <label class="node-pick">Variable <select id="node-pick" class="text-field wide"></select></label>
    <label>Value <span id="node-input"></span></label>
    <span id="node-type" class="footnote"></span>
    <button class="button primary">Send</button>
  </form>`;
}

/** Wires the panel; call once after the page is built. */
export function wireOpcua(page) {
  const rows = page.querySelector("#node-rows");
  rows.addEventListener("click", (e) => {
    const row = e.target.closest(".node-row");
    if (e.target.closest(".node-write")) return commit(row.querySelector(".node-edit"));
    if (!row || e.target.closest(".node-edit")) return;
    choose(row.dataset.key);
    toggle(row.dataset.key);
  });
  rows.addEventListener("focusin", (e) => (tree.current = e.target.closest(".node-row").dataset.key));
  // A value is written only on Enter or with the Write button; leaving the field puts it back.
  rows.addEventListener("input", (e) => e.target.matches(".node-edit") && showEdited(e.target));
  rows.addEventListener("mousedown", (e) => e.target.closest(".node-write") && e.preventDefault()); // keeps the field focused
  rows.addEventListener("focusout", (e) => {
    if (e.target.matches(".node-edit") && !e.relatedTarget?.matches(".node-write")) revert(e.target);
  });
  rows.addEventListener("keydown", (e) => (e.target.matches(".node-edit") ? editKey(e) : treeKey(e)));
  const form = page.querySelector("#node-form");
  form.addEventListener("change", (e) => {
    if (e.target.matches("#node-action")) drawForm();
    if (e.target.matches("#node-action, #node-pick")) drawInput();
  });
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    send();
  });
  draw();
  drawInput();
}

function editKey(e) {
  if (e.key === "Enter") commit(e.target);
  else if (e.key === "Escape") {
    revert(e.target);
    e.target.closest(".node-row").focus();
  } else return;
  e.preventDefault();
}

/** Arrow keys walk the tree: up and down between rows, right opens, left closes or goes to the parent. */
function treeKey(e) {
  const id = tree.current;
  if (!e.target.matches(".node-row") || !id) return;
  const shown = visible().map(([node]) => node);
  const at = shown.indexOf(id);
  const go = (to) => to !== undefined && choose(to, { focus: true });
  if (e.key === "ArrowDown") go(shown[at + 1]);
  else if (e.key === "ArrowUp") go(shown[at - 1]);
  else if (e.key === "ArrowRight") tree.open.has(id) ? go(tree.children.get(id)?.[0]) : toggle(id);
  else if (e.key === "ArrowLeft") tree.open.has(id) ? toggle(id) : go(shown.find((n) => n === tree.parents.get(id)));
  else if (e.key === "Enter") toggle(id);
  else return;
  e.preventDefault();
}

/** Makes a node the current one, and the form's variable if it is one. */
function choose(id, { focus = false } = {}) {
  tree.current = id;
  if (tree.nodes.get(id)?.class === "Variable") pick(id);
  draw();
  if (focus) env.view.querySelector(`#node-rows [aria-selected="true"]`)?.focus();
}

const showEdited = (field) => (field.nextElementSibling.hidden = field.value === field.dataset.value);

function revert(field) {
  field.value = field.dataset.value;
  showEdited(field);
}

/** Writes an edited value. */
async function commit(field) {
  const row = field.closest(".node-row");
  if (await write(row.dataset.key, field)) row.focus();
}

/** Loads the tree once the client is connected and keeps its values fresh. */
export function updateOpcua(connected) {
  if (connected !== tree.connected) {
    tree.connected = connected;
    for (const store of [tree.children, tree.nodes, tree.parents, tree.open, tree.loading]) store.clear();
    if (connected) load(ROOT);
    draw();
  } else if (connected && Date.now() - tree.refreshedAt > REFRESH_MS) {
    refresh();
  }
}

async function load(id) {
  if (tree.loading.has(id)) return;
  tree.loading.add(id);
  draw();
  try {
    const children = await ask({ op: "browse", node: id });
    for (const node of children) {
      tree.nodes.set(node.id, node);
      tree.parents.set(node.id, id);
    }
    tree.children.set(id, children.map((n) => n.id));
  } catch (err) {
    env.attempt(() => Promise.reject(err));
    tree.open.delete(id);
  } finally {
    tree.loading.delete(id);
    draw();
  }
}

function toggle(id) {
  if (tree.open.delete(id)) return draw();
  tree.open.add(id);
  if (tree.children.has(id)) draw();
  else load(id);
}

/** Re-reads the values of the variables on show. */
async function refresh() {
  tree.refreshedAt = Date.now();
  const nodes = visible()
    .map(([id]) => id)
    .filter((id) => tree.nodes.get(id)?.class === "Variable");
  if (!nodes.length) return;
  try {
    for (const value of await ask({ op: "read", nodes })) Object.assign(tree.nodes.get(value.id) ?? {}, value);
    draw();
  } catch {
    // The log shows why; the next refresh tries again.
  }
}

/** Writes what a value field holds, once it fits the variable's type. True when it was written. */
async function write(id, field) {
  const written = await env.attempt(async () => {
    const type = tree.nodes.get(id)?.dataType ?? "this variable";
    if (!field.checkValidity()) throw new Error(field.value ? `${field.value} does not fit ${type}` : `Enter a value for ${type}`);
    const node = await ask({ op: "write", node: id, value: field.value });
    Object.assign(tree.nodes.get(id) ?? {}, node);
    field.dataset.value = node.value;
    if (field.matches(".node-edit")) revert(field);
  });
  if (written) draw();
  return written;
}

/** Runs the form's action on its variable. */
async function send() {
  const $ = (id) => env.view.querySelector(`#${id}`);
  const action = $("node-action").value;
  const id = $("node-pick").value;
  if (action === "write" && id) return write(id, $("node-value"));
  await env.attempt(async () => {
    if (!id) throw new Error("Open an object in the tree to choose one of its variables");
    const message = { target: "", address: "", data: `${action} ${id}`, hex: false };
    await env.invoke("tool_send", { kind: KIND, message });
  });
}

/** Chooses a variable in the form, as a click on its row does. */
function pick(id) {
  const select = env.view.querySelector("#node-pick");
  if (!select) return;
  const action = env.view.querySelector("#node-action");
  if (action.value === "write" && !tree.nodes.get(id)?.writable) action.value = "read";
  drawForm();
  select.value = id;
  drawInput();
}

/** A variable's place in the tree, such as AvaScan › Level. */
function path(id) {
  const names = [];
  for (let at = id; at && tree.nodes.has(at); at = tree.parents.get(at)) names.unshift(tree.nodes.get(at).name);
  return names.join(" › ");
}

/** The nodes on show, in display order, as [id, depth]. */
function visible(parent = ROOT, depth = 0, out = []) {
  for (const id of tree.children.get(parent) ?? []) {
    out.push([id, depth]);
    if (tree.open.has(id)) visible(id, depth + 1, out);
  }
  return out;
}

function draw() {
  drawForm();
  const rows = env.view.querySelector(`.tool[data-kind="${KIND}"] #node-rows`);
  // An edit in progress is left alone until it is done.
  if (!rows || (rows.contains(document.activeElement) && document.activeElement.matches(".node-edit"))) return;
  if (!tree.connected) {
    return patch(rows, `<div class="node-note footnote">Start the client to browse the server's objects.</div>`);
  }
  const shown = visible();
  if (!shown.some(([id]) => id === tree.current)) tree.current = shown[0]?.[0] ?? null;
  patch(
    rows,
    shown.map(([id, depth]) => row(tree.nodes.get(id), depth)).join("") ||
      `<div class="node-note footnote">${tree.loading.has(ROOT) ? "Browsing…" : "The Objects folder is empty."}</div>`,
  );
  for (const field of rows.querySelectorAll(".node-edit")) revert(field); // show the values just read
}

function row(node, depth) {
  const children = tree.children.get(node.id);
  // Whether a variable has children shows only once it was opened; objects usually do.
  const parent = children ? children.length > 0 : node.class !== "Method" && node.class !== "Variable";
  const open = tree.open.has(node.id);
  const current = node.id === tree.current;
  return `<div class="node-row${tree.loading.has(node.id) ? " loading" : ""}" data-key="${escapeHtml(node.id)}" style="--depth: ${depth}"
    role="row" aria-level="${depth + 1}"${parent ? ` aria-expanded="${open}"` : ""} aria-selected="${current}" tabindex="${current ? 0 : -1}">
    <span class="node-name" role="gridcell"><span class="disclosure">${parent ? ICONS.chevron : ""}</span>${escapeHtml(node.name)}</span>
    <span class="node-value" role="gridcell">${value(node)}</span>
    <span class="node-type" role="gridcell">${escapeHtml(node.dataType ?? (node.class === "Variable" ? "" : node.class))}</span>
    <span class="node-id" role="gridcell">${escapeHtml(node.id)}</span>
  </div>`;
}

function value(node) {
  if (!node.writable) return escapeHtml(node.value ?? "");
  const attributes = `class="text-field node-edit" data-value="${escapeHtml(node.value ?? "")}" aria-label="Value of ${escapeHtml(node.name)}" title="Enter writes the value"`;
  return `${editor(node, attributes)}<button type="button" class="button primary node-write" hidden>Write</button>`;
}

/** A field for a value of the node's type: a menu for Boolean, a number field with the type's range, or text. */
function editor(node, attributes) {
  const current = escapeHtml(node.value ?? "");
  const type = node.dataType;
  if (type === "Boolean") {
    const options = ["true", "false"].map((v) => `<option${v === node.value ? " selected" : ""}>${v}</option>`);
    return `<select ${attributes}>${options.join("")}</select>`;
  }
  const range = INTEGER_RANGES[type];
  const kind = range
    ? `type="number" required step="1" min="${range[0]}" max="${range[1]}"`
    : type === "Float" || type === "Double"
      ? `type="number" required step="any"`
      : type === "Int64" || type === "UInt64"
        ? `inputmode="numeric" required pattern="${type === "Int64" ? "-?" : ""}[0-9]+"`
        : `spellcheck="false"`;
  return `<input ${attributes} ${kind} value="${current}">`;
}

/** Lists the variables the tree has found, for the form's action, keeping the one chosen. */
function drawForm() {
  const select = env.view.querySelector(`.tool[data-kind="${KIND}"] #node-pick`);
  if (!select || select.matches(":focus")) return;
  const writing = env.view.querySelector("#node-action").value === "write";
  const variables = [...tree.nodes.values()]
    .filter((n) => n.class === "Variable" && (!writing || n.writable))
    .map((n) => [n.id, path(n.id)])
    .sort((a, b) => a[1].localeCompare(b[1]));
  const chosen = select.value;
  const options = variables.length ? variables : [["", tree.connected ? "Open an object in the tree" : "Not connected"]];
  patch(select, options.map(([id, label]) => `<option value="${escapeHtml(id)}">${escapeHtml(label)}</option>`).join(""));
  if (variables.some(([id]) => id === chosen)) select.value = chosen;
  if (select.value !== chosen) drawInput();
}

/** Shows a value field for writes, typed like the chosen variable. */
function drawInput() {
  const $ = (id) => env.view.querySelector(`#${id}`);
  const node = tree.nodes.get($("node-pick").value);
  const writing = $("node-action").value === "write";
  $("node-input").closest("label").hidden = !writing;
  $("node-input").innerHTML = writing && node ? editor(node, `id="node-value" class="text-field"`) : "";
  $("node-type").textContent = node?.dataType ?? "";
}
