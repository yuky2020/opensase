// Viewer of an OpenSASE isolated browser (ADR-0059). It shows JPEG frames of a browser that
// runs on the isolation node and sends pointer, wheel, key, navigation and size messages back.
// It never sends clipboard contents or files.
"use strict";
(function () {
  const view = document.getElementById("view");
  const img = document.getElementById("frame");
  const status = document.getElementById("status");
  const urlInput = document.getElementById("url");
  const wsURL = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + location.pathname + "ws";
  const ws = new WebSocket(wsURL);
  ws.binaryType = "blob";
  let lastURL = null;
  let open = false;

  function send(msg) {
    if (open) ws.send(JSON.stringify(msg));
  }
  function mods(e) {
    return (e.altKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.metaKey ? 4 : 0) | (e.shiftKey ? 8 : 0);
  }
  function size() {
    const r = view.getBoundingClientRect();
    send({ t: "size", w: Math.floor(r.width), h: Math.floor(r.height) });
  }
  function point(e) {
    const r = img.getBoundingClientRect();
    return { x: Math.max(0, e.clientX - r.left), y: Math.max(0, e.clientY - r.top) };
  }
  const buttons = ["left", "middle", "right"];

  ws.onopen = function () { open = true; status.textContent = "Loading..."; size(); view.focus(); };
  ws.onclose = function () {
    open = false;
    status.textContent = "The isolated browser session has ended. Close this tab or open the site again.";
    img.removeAttribute("src");
  };
  ws.onmessage = function (ev) {
    if (typeof ev.data === "string") {
      try {
        const m = JSON.parse(ev.data);
        if (typeof m.url === "string" && document.activeElement !== urlInput) urlInput.value = m.url;
      } catch (e) { /* ignore */ }
      return;
    }
    if (!(ev.data instanceof Blob)) return;
    const u = URL.createObjectURL(ev.data);
    img.onload = function () { if (lastURL) URL.revokeObjectURL(lastURL); lastURL = u; };
    img.src = u;
    status.textContent = "";
  };

  let resizeTimer = 0;
  window.addEventListener("resize", function () { clearTimeout(resizeTimer); resizeTimer = setTimeout(size, 250); });

  view.addEventListener("mousedown", function (e) {
    view.focus();
    const p = point(e);
    send({ t: "mouse", e: "down", x: p.x, y: p.y, b: buttons[e.button] || "none", c: e.detail || 1, m: mods(e) });
    e.preventDefault();
  });
  view.addEventListener("mouseup", function (e) {
    const p = point(e);
    send({ t: "mouse", e: "up", x: p.x, y: p.y, b: buttons[e.button] || "none", c: e.detail || 1, m: mods(e) });
    e.preventDefault();
  });
  let moveQueued = null;
  view.addEventListener("mousemove", function (e) {
    const first = moveQueued === null;
    moveQueued = { p: point(e), m: mods(e) };
    if (first) {
      requestAnimationFrame(function () {
        send({ t: "mouse", e: "move", x: moveQueued.p.x, y: moveQueued.p.y, m: moveQueued.m });
        moveQueued = null;
      });
    }
  });
  view.addEventListener("wheel", function (e) {
    const p = point(e);
    send({ t: "mouse", e: "wheel", x: p.x, y: p.y, dx: e.deltaX, dy: e.deltaY, m: mods(e) });
    e.preventDefault();
  }, { passive: false });
  view.addEventListener("contextmenu", function (e) { e.preventDefault(); });

  function key(e, kind) {
    if (e.target !== view) return;
    // Copy, cut and paste stay local: they would move data across the isolation boundary.
    if ((e.ctrlKey || e.metaKey) && ["c", "x", "v", "C", "X", "V"].includes(e.key)) { e.preventDefault(); return; }
    const msg = { t: "key", e: kind, key: e.key.slice(0, 32), code: e.code.slice(0, 32), m: mods(e) };
    if (kind === "down" && e.key.length === 1) msg.text = e.key;
    send(msg);
    e.preventDefault();
  }
  view.addEventListener("keydown", function (e) { key(e, "down"); });
  view.addEventListener("keyup", function (e) { key(e, "up"); });
  view.addEventListener("paste", function (e) { e.preventDefault(); });
  view.addEventListener("drop", function (e) { e.preventDefault(); });
  view.addEventListener("dragover", function (e) { e.preventDefault(); });

  document.getElementById("back").onclick = function () { send({ t: "nav", a: "back" }); view.focus(); };
  document.getElementById("forward").onclick = function () { send({ t: "nav", a: "forward" }); view.focus(); };
  document.getElementById("reload").onclick = function () { send({ t: "nav", a: "reload" }); view.focus(); };
  document.getElementById("close").onclick = function () { send({ t: "close" }); };
  document.getElementById("go").addEventListener("submit", function (e) {
    e.preventDefault();
    let u = urlInput.value.trim();
    if (u && !/^https?:\/\//i.test(u)) u = "https://" + u;
    if (u) send({ t: "go", url: u });
    view.focus();
  });
})();
