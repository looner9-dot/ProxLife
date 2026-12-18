import RFB from "/vendor/novnc/core/rfb.js";

let rfb = null;
let term = null;
let fit = null;
let socket = null;
let ping = 0;
let observer = null;
let quiet = false;

function say(text, live) {
  if (typeof globalThis.noteConsole === "function") globalThis.noteConsole(text, live);
}

function cleanup() {
  quiet = true;
  if (ping) {
    clearInterval(ping);
    ping = 0;
  }
  if (observer) {
    observer.disconnect();
    observer = null;
  }
  if (rfb) {
    try { rfb.disconnect(); } catch (err) { /* сокет уже закрыт */ }
    rfb = null;
  }
  if (socket) {
    try { socket.close(); } catch (err) { /* уже закрыт */ }
    socket = null;
  }
  if (term) {
    try { term.dispose(); } catch (err) { /* уже снят */ }
    term = null;
    fit = null;
  }
  quiet = false;
}

function stop() {
  cleanup();
  say(globalThis.t ? globalThis.t("Консоль закрыта.") : "Консоль закрыта.", false);
}

function streamUrl(id, token) {
  const proto = location.protocol === "https:" ? "wss://" : "ws://";
  return proto + location.host + "/api/connections/" + encodeURIComponent(id) + "/console/" + encodeURIComponent(token);
}

function pinScreen(screen) {
  const top = screen.getBoundingClientRect().top;
  const limit = Math.max(280, Math.floor(window.innerHeight - top - 16));
  const next = limit + "px";
  if (screen.style.height !== next) {
    screen.style.height = next;
    screen.style.maxHeight = next;
  }
  screen.style.overflow = "hidden";
}

function pinVnc(screen, target) {
  const width = Math.max(1, screen.clientWidth - 16);
  const height = Math.max(1, screen.clientHeight - 10);
  target.style.width = width + "px";
  target.style.height = height + "px";
  const inner = target.firstElementChild;
  if (inner) {
    inner.style.width = "100%";
    inner.style.height = "100%";
    inner.style.overflow = "hidden";
  }
}

function startVnc(screen, spec, password, token) {
  cleanup();
  screen.replaceChildren();
  pinScreen(screen);
  const target = document.createElement("div");
  target.className = "vnc";
  screen.append(target);
  pinVnc(screen, target);
  const view = new RFB(target, streamUrl(spec.id, token), { credentials: { password } });
  rfb = view;
  view.scaleViewport = true;
  view.resizeSession = true;
  view.focusOnClick = true;
  const refitView = () => {
    pinScreen(screen);
    pinVnc(screen, target);
    view.scaleViewport = true;
  };
  view.addEventListener("connect", () => {
    say("", true);
    refitView();
  });
  observer = new ResizeObserver(refitView);
  observer.observe(screen);
  view.addEventListener("credentialsrequired", () => view.sendCredentials({ password }));
  view.addEventListener("securityfailure", () => {
    say(globalThis.t ? globalThis.t("Proxmox не принял консоль.") : "Proxmox не принял консоль.", false);
  });
  view.addEventListener("disconnect", (event) => {
    if (quiet || rfb !== view) return;
    const clean = event.detail && event.detail.clean;
    const key = clean ? "Консоль закрыта." : "Консоль оборвалась.";
    say(globalThis.t ? globalThis.t(key) : key, false);
  });
  try { view.focus(); } catch (err) { /* кадр ещё без фокуса */ }
}

function startTerm(screen, spec, user, ticket, token) {
  cleanup();
  const Terminal = globalThis.Terminal;
  const Fit = globalThis.FitAddon && globalThis.FitAddon.FitAddon;
  if (!Terminal || !Fit) {
    say(globalThis.t ? globalThis.t("Консоль не загрузилась.") : "Консоль не загрузилась.", false);
    return;
  }
  screen.replaceChildren();
  pinScreen(screen);
  const popped = document.body.classList.contains("console-pop");
  const view = new Terminal({
    cursorBlink: true,
    convertEol: true,
    fontSize: popped ? 16 : 15,
    lineHeight: 1,
    fontFamily: "Liberation Mono, DejaVu Sans Mono, monospace",
    scrollback: 5000,
    theme: { background: "#000000", foreground: "#f4f1ec", cursor: "#ff7a29" },
  });
  const addon = new Fit();
  view.loadAddon(addon);
  view.open(screen);
  const fitNow = () => {
    pinScreen(screen);
    try { addon.fit(); } catch (err) { /* размер ещё не готов */ }
  };
  fitNow();
  term = view;
  fit = addon;
  const ws = new WebSocket(streamUrl(spec.id, token));
  ws.binaryType = "arraybuffer";
  socket = ws;
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const fontsReady = document.fonts && document.fonts.ready ? document.fonts.ready.then(fitNow) : Promise.resolve();
  ws.addEventListener("open", () => {
    if (socket !== ws) return;
    fontsReady.then(() => {
      if (socket !== ws) return;
      fitNow();
      ws.send(String(user || "") + ":" + String(ticket || "") + "\n");
      ws.send("1:" + view.cols + ":" + view.rows + ":");
      ping = setInterval(() => {
        if (ws.readyState === 1) ws.send("2");
      }, 30000);
      say("", true);
      try { view.focus(); } catch (err) { /* кадр ещё без фокуса */ }
    });
  });
  ws.addEventListener("message", (event) => {
    if (socket !== ws) return;
    if (typeof event.data === "string") view.write(event.data);
    else view.write(dec.decode(new Uint8Array(event.data)));
  });
  ws.addEventListener("error", () => {
    if (quiet || socket !== ws) return;
    say(globalThis.t ? globalThis.t("Консоль оборвалась.") : "Консоль оборвалась.", false);
  });
  ws.addEventListener("close", () => {
    if (quiet || socket !== ws) return;
    say(globalThis.t ? globalThis.t("Консоль закрыта.") : "Консоль закрыта.", false);
  });
  view.onData((data) => {
    if (ws.readyState !== 1) return;
    ws.send("0:" + enc.encode(data).length + ":" + data);
  });
  view.onResize(({ cols, rows }) => {
    if (ws.readyState === 1) ws.send("1:" + cols + ":" + rows + ":");
  });
  observer = new ResizeObserver(() => {
    try { addon.fit(); } catch (err) { /* размер ещё не готов */ }
  });
  observer.observe(screen);
}

function refit() {
  const screen = document.getElementById("console-screen");
  if (screen) pinScreen(screen);
  if (fit) {
    try { fit.fit(); } catch (err) { /* экран спрятан */ }
  }
  if (rfb) {
    const target = screen && screen.querySelector(".vnc");
    if (screen && target) pinVnc(screen, target);
    rfb.scaleViewport = true;
  }
}

function sendCad() {
  if (rfb) rfb.sendCtrlAltDel();
}

async function paste() {
  let text = "";
  try {
    text = await navigator.clipboard.readText();
  } catch (err) {
    const title = globalThis.t ? globalThis.t("Вставить") : "Вставить";
    text = window.prompt(title, "") || "";
  }
  if (!text) return;
  if (rfb) rfb.clipboardPasteFrom(text);
  else if (term) term.paste(text);
}

globalThis.ProxConsole = { stop, startVnc, startTerm, sendCad, paste, refit };
