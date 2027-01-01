// Updates of the desktop app: the group in Settings and the hint in the sidebar.
// A web page has no such commands, so both stay hidden there.

const STORAGE_KEY = "avascan.update";
const DAY_MS = 24 * 60 * 60 * 1000;

let ctx; // { invoke, busy, openSettings }
let installed; // the version that runs
let saved = { auto: true, checked: 0, newest: null };
let asking = null; // the check that is on its way
let confirmed = false; // whether the user was told that running things stop

const $ = (id) => document.getElementById(id);
const save = () => localStorage.setItem(STORAGE_KEY, JSON.stringify(saved));
const isNewer = (version) => !!version && version.localeCompare(installed, "en", { numeric: true }) > 0;
const showHint = () => ($("update-hint").hidden = !(saved.auto && isNewer(saved.newest)));

export async function initUpdate(context) {
  ctx = context;
  if (!window.__TAURI__ || !$("update")) return;
  let status;
  try {
    status = await ctx.invoke("update_status");
  } catch {
    return;
  }
  if (!status?.version) return;
  installed = status.version;
  try {
    Object.assign(saved, JSON.parse(localStorage.getItem(STORAGE_KEY)));
  } catch {
    // unreadable settings: keep the defaults
  }
  $("update").hidden = false;
  $("update-version").textContent = `Installed version: ${installed}`;
  if (status.blocked) {
    $("update-state").textContent = status.blocked;
    $("update-check").hidden = true;
    $("update-auto-row").hidden = true;
    return;
  }
  $("update-auto").checked = saved.auto;
  $("update-auto").addEventListener("change", () => {
    saved.auto = $("update-auto").checked;
    save();
    showHint();
  });
  $("update-check").addEventListener("click", check);
  $("update-install").addEventListener("click", install);
  $("update-notes").addEventListener("click", () => ctx.invoke("update_notes").catch(say));
  $("update-hint").addEventListener("click", () => {
    ctx.openSettings();
    check();
  });
  // Closing the settings takes the question back.
  $("options").addEventListener("close", () => {
    if (confirmed && !$("update-install").disabled) showFound(saved.newest);
  });
  showHint();
  if (saved.auto && Math.abs(Date.now() - saved.checked) >= DAY_MS) checkQuietly();
}

const say = (text) => ($("update-state").textContent = String(text));

/** Asks for the newest version and remembers it for the hint. */
function ask() {
  asking ??= (async () => {
    const version = await ctx.invoke("update_check");
    Object.assign(saved, { checked: Date.now(), newest: version });
    save();
    if (!$("update-install").disabled) showFound(version); // not during an update
    showHint();
  })().finally(() => (asking = null));
  return asking;
}

function showFound(version) {
  confirmed = false;
  $("update-notes").hidden = !version;
  $("update-install").hidden = !version;
  $("update-install").textContent = `Update to ${version}`;
  say(version ? `Newest version: ${version}` : "Up to date");
}

/** The check at the start says nothing when it fails, and is tried again at the next start. */
const checkQuietly = () => ask().catch(() => {});

async function check() {
  if ($("update-check").disabled) return;
  $("update-check").disabled = true;
  showFound(null);
  say("Checking…");
  try {
    await ask();
  } catch (err) {
    say(err);
  }
  $("update-check").disabled = false;
}

async function install() {
  const buttons = [$("update-check"), $("update-install")];
  for (const button of buttons) button.disabled = true;
  try {
    if (!confirmed) {
      say("Downloading. AvaScan restarts when it is done.");
      await ctx.invoke("update_download");
    }
    // Asked after the download, as something may have been started meanwhile.
    const busy = ctx.busy();
    if (busy && !confirmed) {
      confirmed = true;
      say(`${busy}. AvaScan restarts to update.`);
      $("update-install").textContent = "Update and restart";
      ctx.openSettings();
    } else {
      say("Installing. AvaScan restarts when it is done.");
      await ctx.invoke("update_install");
    }
  } catch (err) {
    showFound(saved.newest);
    say(err);
    ctx.openSettings();
  }
  for (const button of buttons) button.disabled = false;
}
