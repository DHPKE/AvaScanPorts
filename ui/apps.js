// The apps that open links to devices: chosen in Settings and remembered on this computer.

const STORAGE_KEY = "avascan.apps";
const OTHER = "other";

/** Kinds of links by URL scheme: the app that opens them, their short name and icon. */
const LINK_KINDS = {
  http: { role: "browser", name: "Web", icon: "link" },
  https: { role: "browser", name: "Web", icon: "link" },
  ssh: { role: "terminal", name: "SSH", icon: "terminal" },
  vnc: { role: "vnc", name: "VNC", icon: "screen" },
};

export const linkKind = (url) => LINK_KINDS[url.split(":", 1)[0]];

let ctx; // { invoke, toast }
let chosen = {}; // role -> { name, path }; the system default when missing

export function initApps(context) {
  ctx = context;
  try {
    chosen = JSON.parse(localStorage.getItem(STORAGE_KEY)) ?? {};
  } catch {
    // unreadable settings: start over with the defaults
  }
  for (const select of selects()) select.addEventListener("change", () => choose(select));
}

/** Opens a link with the app chosen for its kind. */
export async function openLink(url) {
  try {
    const note = await ctx.invoke("open_link", { url, app: chosen[linkKind(url)?.role]?.path ?? null });
    if (note) ctx.toast(note, "note");
  } catch (err) {
    ctx.toast(String(err));
  }
}

/** Fills the app menus in Settings with what is installed now. */
export const loadApps = () => Promise.all(selects().map(fill));

const selects = () => [...document.querySelectorAll("select[data-app-role]")];

async function fill(select) {
  const role = select.dataset.appRole;
  const apps = (await ctx.invoke("installed_apps", { role })) ?? [];
  const current = chosen[role];
  if (current && !apps.some((app) => app.path === current.path)) apps.push(current);
  select.replaceChildren(
    new Option("System Default", ""),
    ...apps.map((app) => new Option(app.name, app.path)),
    new Option("Other…", OTHER),
  );
  select.value = current?.path ?? "";
}

async function choose(select) {
  const role = select.dataset.appRole;
  const [option] = select.selectedOptions;
  try {
    const app = option.value === OTHER ? await ctx.invoke("choose_app", { role }) : { name: option.text, path: option.value };
    if (app?.path) chosen[role] = app;
    else if (app) delete chosen[role]; // the system default; a cancelled choice changes nothing
    localStorage.setItem(STORAGE_KEY, JSON.stringify(chosen));
  } catch (err) {
    ctx.toast(String(err));
  }
  await fill(select);
}
