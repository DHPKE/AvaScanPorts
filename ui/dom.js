// Small helpers shared by every page: escaping, wording, copying, and updating
// the document in place.

export const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

/** A number with its noun: "1 item", "2,000 items". */
export const count = (n, noun, plural = `${noun}s`) => `${n.toLocaleString("en")} ${n === 1 ? noun : plural}`;

export const isIp = (text) => /^(\d{1,3}\.){3}\d{1,3}$/.test(text) && text.split(".").every((o) => Number(o) <= 255);

/** Copies text, also where the clipboard API is missing (a web page without HTTPS). */
export function copyText(text) {
  const write = (e) => {
    e.clipboardData.setData("text/plain", text);
    e.preventDefault();
    e.stopImmediatePropagation();
  };
  document.addEventListener("copy", write, { capture: true, once: true });
  document.execCommand("copy");
  document.removeEventListener("copy", write, { capture: true });
}

// ---------- Updating in place ----------

/**
 * Makes the children of `parent` match `html`, changing only what differs.
 * Elements with a data-key or an id stay the same elements while they are
 * listed, so focus, clicks in progress, selections and scrolling survive.
 */
export function patch(parent, html) {
  const template = document.createElement("template");
  template.innerHTML = html;
  patchChildren(parent, template.content);
}

const keyOf = (node) => (node.nodeType === Node.ELEMENT_NODE && (node.dataset.key ?? node.id)) || null;
const sameKind = (a, b) => a.nodeName === b.nodeName;

function patchChildren(parent, wanted) {
  const nodes = [...wanted.childNodes];
  const wantedKeys = new Set(nodes.map(keyOf).filter(Boolean));
  const present = new Map([...parent.children].filter(keyOf).map((el) => [keyOf(el), el]));
  let at = parent.firstChild;
  const drop = () => {
    const next = at.nextSibling;
    at.remove();
    at = next;
  };
  for (const node of nodes) {
    while (at && keyOf(at) && !wantedKeys.has(keyOf(at))) drop();
    const key = keyOf(node);
    const match = key ? present.get(key) : at && !keyOf(at) ? at : null;
    if (!match || !sameKind(match, node)) {
      parent.insertBefore(node, at);
      continue;
    }
    if (match === at) at = at.nextSibling;
    else parent.insertBefore(match, at);
    patchNode(match, node);
  }
  while (at) drop();
}

function patchNode(node, wanted) {
  if (node.nodeType !== Node.ELEMENT_NODE) {
    if (node.data !== wanted.data) node.data = wanted.data;
    return;
  }
  for (const { name } of [...node.attributes]) if (!wanted.hasAttribute(name)) node.removeAttribute(name);
  for (const { name, value } of wanted.attributes) if (node.getAttribute(name) !== value) node.setAttribute(name, value);
  patchChildren(node, wanted);
}
