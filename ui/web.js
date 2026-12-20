// Backend of the web edition (avascan-web): each command is a POST to
// api/<command>, relative to the page, so it also works behind a reverse proxy
// under a sub-path.

export async function invoke(command, args = {}) {
  // Links open in this browser, which is on the network being scanned.
  if (command === "open_link") return openLink(args.url);
  const res = await fetch(`api/${encodeURIComponent(command)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(args),
    credentials: "same-origin",
  });
  const text = await res.text();
  let body = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    // a proxy error page or similar
  }
  if (!res.ok) throw typeof body === "string" ? body : `AvaScan: ${res.status} ${res.statusText}`;
  return body;
}

// Only links to IPv4 hosts, like the desktop app.
function openLink(url) {
  const m = /^(https?|ssh):\/\/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?\/?$/.exec(url ?? "");
  if (!m) throw "Links must point at an IPv4 address";
  if (m[1] === "ssh") location.href = url; // handed to the system's SSH handler, if any
  else window.open(url, "_blank", "noopener,noreferrer");
  return null;
}
