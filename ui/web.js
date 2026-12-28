// Backend of the web edition (avascan-web): each command is a POST to
// api/<command>, relative to the page, so it also works behind a reverse proxy
// under a sub-path.

export async function invoke(command, args = {}) {
  // Links open in this browser, which is on the network being scanned.
  if (command === "open_link") return openLink(args.url, args.app);
  if (command === "installed_apps") return [...APPS[args.role]];
  if (command === "choose_app") return chooseApp();
  // Files go to this browser's downloads.
  if (command === "save_text") return download(args.name, new Blob([args.text], { type: "text/plain" }));
  if (command === "save_packets") return download(args.name, await (await post("analyzer_pcap")).blob());
  if (command === "preview_read") return (await post(command, args)).arrayBuffer();
  const text = await (await post(command, args)).text();
  return text ? JSON.parse(text) : null;
}

/** Sends a command; a refused one throws the server's reason. */
async function post(command, args = {}) {
  const res = await fetch(`api/${encodeURIComponent(command)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(args),
    credentials: "same-origin",
  });
  if (res.ok) return res;
  const reason = await res.json().catch(() => null); // a proxy error page or similar
  throw typeof reason === "string" ? reason : `AvaScan: ${res.status} ${res.statusText}`;
}

function download(name, blob) {
  const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60_000); // once the browser has read it
  return true;
}

/**
 * A web page cannot start apps by itself, only follow links and leave the rest
 * to the system. So the "apps" here are link templates, or COPY.
 */
const COPY = "copy";
const APPS = {
  browser: [
    { name: "Microsoft Edge", path: "microsoft-edge:{url}" },
    { name: "Copy Address", path: COPY },
  ],
  terminal: [{ name: "Copy SSH Command", path: COPY }],
  vnc: [{ name: "Copy Address", path: COPY }],
};

/** Asks for a link template, for an app or web client that has links of its own. */
function chooseApp() {
  const path = prompt("Link that opens the app. {host}, {port} and {url} stand for the device:", "https://example.com/?host={host}&port={port}")?.trim();
  if (!path) return null;
  if (!/^[a-z][a-z\d+.-]*:/i.test(path) || /^(javascript|data|vbscript|blob):/i.test(path)) throw "Enter a link, such as https://… or app://…";
  return { name: path.split(/[/?{]/).filter(Boolean).slice(0, 2).join("//"), path };
}

/** Opens a link to a device; only IPv4 hosts, like the desktop app. */
async function openLink(url, app) {
  const m = /^(https?|ssh|vnc):\/\/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?\/?$/.exec(url ?? "");
  if (!m) throw "Links must point at an IPv4 address";
  const [, scheme, host, port = ""] = m;
  if (app === COPY) return copy(scheme === "ssh" ? `ssh ${host} -p ${port || 22}` : scheme === "vnc" ? `${host}:${port || 5900}` : url);
  const values = { host, port, url };
  const link = app ? app.replace(/\{(host|port|url)\}/g, (_, name) => values[name]) : url;
  if (/^https?:/i.test(link)) window.open(link, "_blank", "noopener,noreferrer");
  else location.href = link; // handed to the app registered for such links, if any
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    return `Copied: ${text}`;
  } catch {
    prompt("Copy this:", text); // the clipboard needs HTTPS
  }
}
