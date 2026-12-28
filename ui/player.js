// The preview window: shows a live stream over the page. AvaScan fetches the
// stream and repacks it, and the window asks for what arrived a few times a
// second. WebRTC comes straight from the server; AvaScan only connects the two.

import { ICONS } from "./sections.js";
import { escapeHtml } from "./dom.js";

const POLL_MS = 200;
/** Failed requests in a row until the window gives up. */
const MAX_FAILURES = 5;
/** Decoding errors until the window gives up. */
const MAX_RESTARTS = 3;
/** Seconds of video kept behind the picture, and fetched ahead of it. */
const KEEP_BEHIND = 15;
const FETCH_AHEAD = 30;
/** Seconds a live picture stays behind, and how far behind it skips ahead. */
const LIVE_DELAY = 1;
const TOO_LATE = 4;
/** Milliseconds pictures wait, to be shown at an even pace. */
const PICTURE_DELAY = 400;
/** Longest wait for the addresses of this computer. */
const GATHERING_MS = 2000;
/** Stops up to this long go without a message. */
const SHORT_STOP_MS = 1500;

/** The kinds of pieces in an answer (see crates/avascan-core/src/tools/preview). */
const PIECES = ["status", "tracks", "media", "answer", "picture"];

/** The checks whose streams can be shown. */
const PREVIEWS = ["hls-client", "srt-client", "webrtc-client", "mpeg-ts-client", "ndi-client"];
export const canPreview = (kind) => PREVIEWS.includes(kind);

let env; // { invoke }
const windows = new Map(); // address -> Player
let front = 20; // the z-index of the window in front, above the page
let isBlocked = false; // the page may not play video

document.addEventListener("securitypolicyviolation", (e) => (isBlocked ||= e.effectiveDirective === "media-src"));

export const initPlayer = (environment) => (env = environment);

/** Opens a window for the stream of `config`, in place of the one it has. */
export function openPreview(config, title = withoutLogin(config.host)) {
  windows.get(config.host)?.close();
  windows.set(config.host, new Player(config, title));
}

const withoutLogin = (address) => address.replace(/:\/\/[^/@]*@(?=[^/])/, "://");
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

class Player {
  constructor(config, title) {
    this.config = config;
    this.isLive = config.kind !== "hls-client"; // HLS has its own, longer delay
    this.restarts = 0;
    this.element = document.createElement("section");
    this.element.className = "player";
    this.element.setAttribute("role", "dialog");
    this.element.setAttribute("aria-label", `Preview of ${title}`);
    this.element.innerHTML = `
      <header class="player-header"><h2 title="${escapeHtml(title)}">${escapeHtml(title)}</h2>
        <button class="icon-button" data-do="close" title="Close" aria-label="Close preview">${ICONS.close}</button></header>
      <div class="player-screen"><video autoplay muted playsinline></video><canvas hidden></canvas>
        <div class="player-message" role="status"><p></p><button class="button" data-do="start" hidden>Try Again</button></div></div>
      <footer class="player-footer"><span class="footnote"></span>
        <button class="icon-button" data-do="mute" hidden></button>
        <button class="icon-button" data-do="fullscreen" title="Full screen" aria-label="Full screen">${ICONS.fullscreen}</button></footer>`;
    const $ = (selector) => this.element.querySelector(selector);
    [this.video, this.canvas, this.message, this.retry] = ["video", "canvas", ".player-message", "[data-do=start]"].map($);
    [this.details, this.mute] = [".player-footer .footnote", "[data-do=mute]"].map($);
    this.element.addEventListener("click", (e) => {
      const action = e.target.closest("[data-do]")?.dataset.do;
      if (action) this[action === "mute" ? "toggleSound" : action]();
    });
    this.element.addEventListener("keydown", (e) => {
      if (e.key !== "Escape" || document.fullscreenElement) return;
      e.preventDefault();
      this.close();
    });
    this.video.addEventListener("playing", () => this.say(""));
    this.video.addEventListener("waiting", () => {
      clearTimeout(this.pause);
      this.pause = setTimeout(() => this.run && !this.isPlaying() && this.say(this.problem || "The stream stopped. Waiting for more…"), SHORT_STOP_MS);
    });
    this.video.addEventListener("error", () => this.recover());
    this.element.addEventListener("pointerdown", () => (this.element.style.zIndex = ++front));
    makeMovable(this.element, $(".player-header"));
    this.element.style.translate = `${-24 * windows.size}px ${-24 * windows.size}px`;
    this.element.style.zIndex = ++front;
    document.body.append(this.element);
    $("[data-do=close]").focus();
    this.showSound(false);
    this.start();
  }

  /** Connects, also again after a failure. */
  async start() {
    await this.stop();
    const run = (this.run = {}); // replaced when the preview stops or starts again
    this.say("Connecting…");
    try {
      const offer = this.config.kind === "webrtc-client" ? await this.offer() : null;
      const id = await env.invoke("preview_open", { config: this.config, offer });
      if (this.run !== run) return void env.invoke("preview_close", { id });
      this.id = id;
      await this.poll(run);
    } catch (err) {
      if (this.run === run) this.fail(String(err?.message ?? err));
    }
  }

  async stop() {
    this.run = null;
    this.buffers = [];
    this.pace = undefined;
    this.problem = this.note = "";
    this.connection?.close();
    this.connection = null;
    this.video.srcObject = null;
    if (this.video.src) {
      URL.revokeObjectURL(this.video.src);
      this.video.removeAttribute("src");
      this.video.load();
    }
    const { id } = this;
    this.id = null;
    if (id) await env.invoke("preview_close", { id }).catch(() => {}); // it closes by itself later
  }

  close() {
    this.stop();
    this.element.remove();
    if (windows.get(this.config.host) === this) windows.delete(this.config.host);
  }

  /** Fetches what arrived until the preview stops. */
  async poll(run) {
    let failures = 0;
    while (this.run === run) {
      try {
        const answer = await env.invoke("preview_read", { id: this.id, room: this.hasRoom() });
        if (this.run !== run) return;
        failures = 0;
        for (const piece of piecesOf(answer)) this[piece.kind](piece);
      } catch (err) {
        if (typeof err === "string" || ++failures === MAX_FAILURES) throw err; // refused, or gone for good
      }
      this.keepUp();
      await sleep(POLL_MS);
    }
  }

  // ---------- What the pieces hold ----------

  status({ content }) {
    const { notes, ended } = JSON.parse(text(content));
    for (const { direction, text } of notes) {
      if (direction === "error") this.problem = text;
      else if (direction === "in") this.note = text;
    }
    if (notes.length && !this.isPlaying()) this.say(this.problem || notes.at(-1).text);
    const { videoWidth: width, videoHeight: height } = this.video;
    this.details.textContent = [width && `${width}×${height}`, this.note].filter(Boolean).join(" · ");
    if (ended && this.problem && !this.isPlaying()) this.fail(this.problem);
  }

  /** New tracks: the player starts over with them. */
  tracks({ content }) {
    const mimes = JSON.parse(text(content));
    this.problem = "";
    const Source = window.MediaSource ?? window.ManagedMediaSource; // iPhones have the managed one
    const [picture] = mimes;
    if (!Source?.isTypeSupported(picture)) throw `This browser cannot play the format of this stream (${picture})`;
    const source = new Source();
    this.buffers = mimes.map((mime) => ({ mime: Source.isTypeSupported(mime) ? mime : null, waiting: [], buffer: null }));
    this.showSound(this.buffers.some(({ mime }) => mime?.startsWith("audio") || mime?.includes(",")));
    source.addEventListener("sourceopen", () => {
      URL.revokeObjectURL(this.video.src);
      for (const track of this.buffers.filter(({ mime }) => mime)) {
        track.buffer = source.addSourceBuffer(track.mime);
        track.buffer.addEventListener("updateend", () => this.append(track));
        this.append(track);
      }
    }, { once: true });
    this.video.disableRemotePlayback = true; // the managed one needs this
    this.video.src = URL.createObjectURL(source);
  }

  media({ track, content }) {
    const target = this.buffers[track];
    if (!target?.mime) return; // sound this browser cannot play
    target.waiting.push(content);
    this.append(target);
  }

  /** Hands the next piece to the browser, or makes room for it. */
  append({ buffer, waiting }) {
    if (!buffer || buffer.updating || !waiting.length || this.video.error) return;
    const { buffered } = buffer;
    const old = this.video.currentTime - KEEP_BEHIND;
    if (buffered.length && buffered.start(0) < old - KEEP_BEHIND) return buffer.remove(0, old);
    try {
      buffer.appendBuffer(waiting[0]);
      waiting.shift();
    } catch (err) {
      if (err.name !== "QuotaExceededError") throw err;
      if (buffered.length && buffered.start(0) < this.video.currentTime - 1) buffer.remove(0, this.video.currentTime - 1);
    }
  }

  async answer({ content }) {
    const { connection } = this;
    await connection.setRemoteDescription({ type: "answer", sdp: text(content) }).catch((err) => connection === this.connection && this.fail(err.message));
  }

  async picture({ content }) {
    const time = new DataView(content.buffer, content.byteOffset).getUint32(0);
    const bitmap = await createImageBitmap(new Blob([content.subarray(4)], { type: "image/jpeg" }));
    const now = performance.now();
    // The first picture sets the pace; one that comes too late sets it anew.
    this.pace ??= now + PICTURE_DELAY - time;
    if (this.pace + time < now) this.pace = now + PICTURE_DELAY - time;
    setTimeout(() => this.draw(bitmap), this.pace + time - now);
  }

  draw(bitmap) {
    this.lastPicture = performance.now();
    this.video.hidden = true;
    this.canvas.hidden = false;
    if (this.canvas.width !== bitmap.width) this.canvas.width = bitmap.width;
    if (this.canvas.height !== bitmap.height) this.canvas.height = bitmap.height;
    this.canvas.getContext("2d").drawImage(bitmap, 0, 0);
    bitmap.close();
    this.say("");
  }

  // ---------- WebRTC ----------

  /** What this browser can receive, with the addresses it can be reached at. */
  async offer() {
    if (!window.RTCPeerConnection) throw "This window cannot play WebRTC. Open the stream in a browser instead.";
    const connection = (this.connection = new RTCPeerConnection());
    for (const kind of ["video", "audio"]) connection.addTransceiver(kind, { direction: "recvonly" });
    connection.addEventListener("track", ({ streams, track }) => {
      this.video.srcObject = streams[0] ?? new MediaStream([...(this.video.srcObject?.getTracks() ?? []), track]);
      if (track.kind === "audio") this.showSound(true);
    });
    connection.addEventListener("connectionstatechange", () => {
      if (connection === this.connection && connection.connectionState === "failed") {
        this.fail("The media does not arrive. It comes straight from the server, so this computer has to reach the server's network.");
      }
    });
    const gathered = new Promise((done) =>
      connection.addEventListener("icegatheringstatechange", () => connection.iceGatheringState === "complete" && done()),
    );
    await connection.setLocalDescription(await connection.createOffer());
    await Promise.race([gathered, sleep(GATHERING_MS)]);
    return connection.localDescription.sdp;
  }

  // ---------- Playing ----------

  isPlaying() {
    if (!this.canvas.hidden) return performance.now() - this.lastPicture < 3000;
    return !this.video.paused && this.video.readyState > 2;
  }

  /** Seconds of video that wait to be shown. */
  ahead() {
    const { buffered, currentTime } = this.video;
    return buffered.length ? buffered.end(buffered.length - 1) - currentTime : 0;
  }

  hasRoom() {
    return this.ahead() < FETCH_AHEAD && (this.buffers ?? []).every(({ waiting }) => waiting.length < 100);
  }

  /** Keeps the picture close behind a live stream, and skips over gaps. */
  keepUp() {
    const { video } = this;
    const { buffered, currentTime } = video;
    if (video.srcObject || !buffered.length) return;
    const last = buffered.length - 1;
    const [start, end] = [buffered.start(last), buffered.end(last)];
    const stuck = video.readyState < 3 && currentTime < start;
    if (this.isLive && end - currentTime > TOO_LATE) video.currentTime = Math.max(start, end - LIVE_DELAY);
    else if (stuck) video.currentTime = start;
    if (!this.isLive) return;
    // A little faster or slower goes unnoticed, unlike a stop.
    const ahead = this.ahead();
    video.playbackRate = ahead < LIVE_DELAY / 2 ? 0.95 : ahead > LIVE_DELAY * 2 ? 1.05 : 1;
  }

  /** Starts over after the browser failed to decode something. */
  recover() {
    if (!this.video.getAttribute("src")) return; // it was taken away
    if (isBlocked) return this.fail("The web server in front of AvaScan does not let its pages play video. Its Content-Security-Policy needs “media-src blob:”.");
    if (++this.restarts > MAX_RESTARTS) return this.fail(`This browser cannot decode the stream. ${this.video.error?.message ?? ""}`.trim());
    this.start();
  }

  // ---------- The window ----------

  /** Shows a message instead of the picture; an empty one shows the picture. */
  say(message) {
    this.message.hidden = !message;
    this.message.querySelector("p").textContent = message;
    this.retry.hidden = true;
  }

  fail(message) {
    this.stop();
    this.canvas.hidden = true;
    this.say(message);
    this.retry.hidden = false;
  }

  showSound(has) {
    this.mute.hidden = !has;
    const { muted } = this.video;
    this.mute.innerHTML = muted ? ICONS.muted : ICONS.audio;
    this.mute.title = muted ? "Turn sound on" : "Turn sound off";
    this.mute.setAttribute("aria-label", this.mute.title);
  }

  toggleSound() {
    this.video.muted = !this.video.muted;
    this.showSound(true);
  }

  fullscreen() {
    const shown = this.canvas.hidden ? this.video : this.canvas;
    if (shown.requestFullscreen) shown.requestFullscreen().catch(() => {});
    else (shown.webkitRequestFullscreen ?? shown.webkitEnterFullscreen)?.call(shown);
  }
}

const text = (bytes) => new TextDecoder().decode(bytes);

/** The pieces in an answer: kind, track, size in four bytes, content. */
function* piecesOf(answer) {
  const bytes = new Uint8Array(answer);
  const view = new DataView(bytes.buffer);
  for (let at = 0; at < bytes.length; ) {
    const size = view.getUint32(at + 2);
    yield { kind: PIECES[bytes[at]], track: bytes[at + 1], content: bytes.subarray(at + 6, at + 6 + size) };
    at += 6 + size;
  }
}

/** Lets `handle` drag `element` around, as far as the page goes. */
function makeMovable(element, handle) {
  handle.addEventListener("pointerdown", (down) => {
    if (down.button !== 0 || down.target.closest("button")) return;
    const [x, y] = getComputedStyle(element).translate.split(" ").map((v) => parseFloat(v) || 0);
    const box = element.getBoundingClientRect();
    const within = (value, low, high) => Math.min(Math.max(value, low), high);
    const move = (e) => {
      const left = within(e.clientX - down.clientX, -box.left, innerWidth - box.right);
      const top = within(e.clientY - down.clientY, -box.top, innerHeight - box.bottom);
      element.style.translate = `${x + left}px ${(y || 0) + top}px`;
    };
    handle.setPointerCapture(down.pointerId);
    handle.addEventListener("pointermove", move);
    handle.addEventListener("lostpointercapture", () => handle.removeEventListener("pointermove", move), { once: true });
  });
}
