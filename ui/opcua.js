// OPC UA node tree: browses the server's address space from the Objects folder
// and edits variable values in place, typed as the variable's current value.
// Below it, a form reads, writes or subscribes to any variable the tree has found.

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

let env; // { invoke, escapeHtml, toast, view }
const tree = {
  connected: false,
  children: new Map(), // node id -> child ids, once browsed
  nodes: new Map(), // node id -> { id, name, class, value?, dataType?, writable? }
  parents: new Map(), // node id -> parent id
  open: new Set(),
  loading: new Set(),
  refreshedAt: 0,
};

export function initOpcua(environment) {
  env = environment;
}

const ask = (request) => env.invoke("tool_request", { kind: KIND, request });

/** The tree and its form, filled in by `updateOpcua`. */
export function opcuaPanel() {
  return `<div class="node-tree">
    <div class="node-row node-head"><span>Name</span><span>Value</span><span>Type</span><span>Node ID</span></div>
    <div id="node-rows" class="node-rows"></div>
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
    if (!row || e.target.closest(".node-edit")) return;
    if (tree.nodes.get(row.dataset.id)?.class === "Variable") pick(row.dataset.id);
    toggle(row.dataset.id);
  });
  rows.addEventListener("change", (e) => {
    const edit = e.target.closest(".node-edit");
    if (edit) write(edit.closest(".node-row").dataset.id, edit);
  });
  rows.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && e.target.matches("input.node-edit")) {
      e.target.value = e.target.defaultValue;
      e.target.blur();
    }
  });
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
    env.toast(String(err));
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

/** Writes what a value field holds, once it fits the variable's type. */
async function write(id, field) {
  if (!field.checkValidity()) {
    env.toast(`${field.value} does not fit ${tree.nodes.get(id)?.dataType ?? "this variable"}`);
    return;
  }
  try {
    Object.assign(tree.nodes.get(id) ?? {}, await ask({ op: "write", node: id, value: field.value }));
  } catch (err) {
    env.toast(String(err));
  }
  draw();
}

/** Runs the form's action on its variable. */
async function send() {
  const $ = (id) => env.view.querySelector(`#${id}`);
  const action = $("node-action").value;
  const id = $("node-pick").value;
  if (!id) return env.toast("Open an object in the tree to choose one of its variables");
  if (action === "write") return write(id, $("node-value"));
  const message = { target: "", address: "", data: `${action} ${id}`, hex: false };
  try {
    await env.invoke("tool_send", { kind: KIND, message });
  } catch (err) {
    env.toast(String(err));
  }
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
  if (!rows || rows.contains(document.activeElement)) return;
  if (!tree.connected) {
    rows.innerHTML = `<div class="node-note footnote">Start the client to browse the server's objects.</div>`;
    return;
  }
  const shown = visible();
  rows.innerHTML = shown.length
    ? shown.map(([id, depth]) => row(tree.nodes.get(id), depth)).join("")
    : `<div class="node-note footnote">${tree.loading.has(ROOT) ? "Browsing…" : "The Objects folder is empty."}</div>`;
}

function row(node, depth) {
  const { escapeHtml } = env;
  const children = tree.children.get(node.id);
  const leaf = node.class === "Method" || children?.length === 0;
  const state = tree.loading.has(node.id) ? "loading" : tree.open.has(node.id) ? "open" : "";
  return `<div class="node-row ${escapeHtml(node.class)} ${state}" data-id="${escapeHtml(node.id)}" style="--depth: ${depth}">
    <span class="node-name"><span class="disclosure">${leaf ? "" : "▸"}</span>${escapeHtml(node.name)}</span>
    <span class="node-value">${value(node)}</span>
    <span class="node-type">${escapeHtml(node.dataType ?? (node.class === "Variable" ? "" : node.class))}</span>
    <span class="node-id">${escapeHtml(node.id)}</span>
  </div>`;
}

function value(node) {
  return node.writable ? editor(node, `class="text-field node-edit" title="Enter writes the value"`) : env.escapeHtml(node.value ?? "");
}

/** A field for a value of the node's type: a menu for Boolean, a number field with the type's range, or text. */
function editor(node, attributes) {
  const current = env.escapeHtml(node.value ?? "");
  const type = node.dataType;
  if (type === "Boolean") {
    const options = ["true", "false"].map((v) => `<option${v === node.value ? " selected" : ""}>${v}</option>`);
    return `<select ${attributes}>${options.join("")}</select>`;
  }
  const range = INTEGER_RANGES[type];
  const kind = range
    ? `type="number" step="1" min="${range[0]}" max="${range[1]}"`
    : type === "Float" || type === "Double"
      ? `type="number" step="any"`
      : type === "Int64" || type === "UInt64"
        ? `inputmode="numeric" pattern="${type === "Int64" ? "-?" : ""}[0-9]+"`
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
  select.innerHTML = variables.length
    ? variables.map(([id, label]) => `<option value="${env.escapeHtml(id)}">${env.escapeHtml(label)}</option>`).join("")
    : `<option value="">${tree.connected ? "Open an object in the tree" : "Not connected"}</option>`;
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
