// Shared helpers: DOM builder, badges, info popovers, polling, theme, banners.
// All CSV-derived text goes through textContent (the builder never uses innerHTML).
window.IDS = window.IDS || {};
(function () {
  const body = document.body;
  IDS.demo = body.dataset.demo === "true";
  IDS.refreshMs = Math.max(1, parseFloat(body.dataset.refresh) || 3) * 1000;
  IDS.reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ---- DOM builder: h("div", {class:"x", text:"hi", on:{click:fn}}, child, ...)
  IDS.h = function (tag, attrs, ...kids) {
    const el = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => {
      if (v === null || v === undefined || v === false) return;
      if (k === "text") el.textContent = v;
      else if (k === "class") el.className = v;
      else if (k === "on") Object.entries(v).forEach(([ev, fn]) => el.addEventListener(ev, fn));
      else el.setAttribute(k, v === true ? "" : v);
    });
    kids.flat().forEach((c) => {
      if (c === null || c === undefined || c === false) return;
      el.append(c.nodeType ? c : document.createTextNode(String(c)));
    });
    return el;
  };
  const h = IDS.h;
  IDS.clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
  IDS.$ = (sel, root) => (root || document).querySelector(sel);

  // ---- formatting
  IDS.num = (n) => (n === null || n === undefined ? "–" : Number(n).toLocaleString());
  IDS.dec = (n, d = 1) => (n === null || n === undefined ? "–" : Number(n).toLocaleString(undefined, { maximumFractionDigits: d }));
  IDS.shortTime = (s) => (s ? s.slice(11) : "–");
  IDS.bytes = (n) => {
    const u = ["B", "KB", "MB", "GB"]; let i = 0; n = Number(n) || 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return IDS.dec(n, i ? 1 : 0) + " " + u[i];
  };

  // ---- attack type metadata (same colour, glyph and label everywhere)
  IDS.ATTACKS = {
    port_scan: { label: "Port scan", glyph: "◆",
      about: "One source probing many ports on a machine to find which services are open." },
    syn_flood: { label: "SYN flood", glyph: "▲",
      about: "A burst of connection requests (TCP SYN packets) that never complete, which can exhaust a server's connection table." },
    icmp_flood: { label: "ICMP flood", glyph: "■",
      about: "A burst of ping (ICMP echo) requests meant to overwhelm a host or its link." },
  };
  IDS.attack = function (type) {
    const known = IDS.ATTACKS[type];
    if (known) return Object.assign({ key: type }, known);
    return { key: "other", glyph: "●",
      label: String(type || "Other").replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()).replace(/^Ml /, "ML "),
      about: "An alert type this dashboard does not have a description for. Check which detector raised it." };
  };
  IDS.color = (key) => getComputedStyle(document.documentElement)
    .getPropertyValue("--c-" + key.replace(/_/g, "-")).trim() || "#888";
  IDS.cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  IDS.attackBadge = (type) => {
    const a = IDS.attack(type);
    return h("span", { class: "badge" }, h("span", { class: "glyph t-" + a.key, "aria-hidden": "true", text: a.glyph }), a.label);
  };
  const SEV_ICON = { Critical: "✖", High: "⚠", Medium: "◐", Low: "○", Unrated: "?" };
  IDS.sevBadge = (sev) => h("span", { class: "badge sev-" + sev },
    h("span", { "aria-hidden": "true", text: SEV_ICON[sev] || "?" }), sev);
  // "New" tracking: alerts present when the page first loaded are not new; any alert that
  // shows up afterwards keeps a "New" tag for 60 s, however many times the table is redrawn.
  IDS.freshness = function (holdMs) {
    const seen = new Map(); let ready = false; holdMs = holdMs || 60000;
    return {
      observe(list) { const now = Date.now(); list.forEach((a) => { if (!seen.has(a.id)) seen.set(a.id, ready ? now : 0); }); ready = true; },
      isNew(a) { const t = seen.get(a.id); return !!t && Date.now() - t < holdMs; },
    };
  };
  IDS.newBadge = () => h("span", { class: "badge new", text: "New" });
  IDS.detBadge = (d) => h("span", { class: "badge det-" + (d === "rule" || d === "ml" ? d : "unknown") },
    h("span", { "aria-hidden": "true", text: d === "rule" ? "§" : d === "ml" ? "∿" : "?" }),
    d === "rule" ? "Rule-based" : d === "ml" ? "ML" : d);

  // ---- info popovers (click or focus; Esc closes)
  IDS.info = function (text, label) {
    const id = "tip-" + Math.random().toString(36).slice(2, 8);
    const tip = h("span", { class: "tip", id, role: "tooltip", hidden: true, text });
    const btn = h("button", { type: "button", "aria-label": "About: " + (label || "this metric"),
      "aria-describedby": id, "aria-expanded": "false", text: "i" });
    const wrap = h("span", { class: "info" }, btn, tip);
    const set = (open) => { tip.hidden = !open; btn.setAttribute("aria-expanded", String(open)); };
    btn.addEventListener("click", () => set(tip.hidden));
    wrap.addEventListener("mouseenter", () => set(true));
    wrap.addEventListener("mouseleave", () => set(false));
    wrap.addEventListener("keydown", (e) => { if (e.key === "Escape") { set(false); btn.focus(); } });
    btn.addEventListener("blur", () => set(false));
    return wrap;
  };
  IDS.mountInfo = (id, text, label) => { const el = document.getElementById(id); if (el) { IDS.clear(el); el.append(IDS.info(text, label)); } };

  IDS.empty = (title, hint) => h("div", { class: "empty" }, h("strong", { text: title }), hint ? h("span", { text: hint }) : null);

  IDS.table = function (headers, rows, opts) {
    opts = opts || {};
    const thead = h("thead", {}, h("tr", {}, headers.map((c) => h("th", { scope: "col", class: c.num ? "num" : "" , text: c.text || c }))));
    const tbody = h("tbody", {}, rows.map((r) => h("tr", {}, r.map((cell, i) =>
      h("td", { class: headers[i] && headers[i].num ? "num" : "" }, cell)))));
    const t = h("table", {}, opts.caption ? h("caption", { class: "sr-only", text: opts.caption }) : null, thead, tbody);
    return t;
  };

  // ---- banners
  const banner = document.getElementById("error-banner");
  IDS.showError = (msg, retry) => {
    document.getElementById("error-text").textContent = msg;
    banner.hidden = false;
    document.getElementById("error-retry").onclick = () => { retry ? retry() : IDS.refreshNow(); };
  };
  IDS.clearError = () => { banner.hidden = true; };

  // ---- connection state + status strip
  const pill = document.getElementById("state-pill");
  const ICON = { live: "●", idle: "◌", demo: "▣", down: "✕", loading: "…" };
  const TEXT = { live: "Live", idle: "No recent data", demo: "Demo", down: "Disconnected", loading: "Connecting" };
  IDS.setState = (s) => {
    pill.dataset.state = s;
    document.getElementById("state-icon").textContent = ICON[s];
    document.getElementById("state-text").textContent = TEXT[s];
  };
  let lastOk = null;
  const agoEl = document.getElementById("updated-ago");
  setInterval(() => {
    if (lastOk === null) return;
    const s = Math.max(0, Math.round((Date.now() - lastOk) / 1000));
    agoEl.textContent = s + " s ago";
  }, 1000);

  IDS.applyHealth = (hl) => {
    IDS.setState(hl.state);
    if (hl.state === "idle") {
      agoEl.title = "The IDS has not written anything for more than 2 minutes.";
    }
  };

  // ---- polling: one timer, pausable, skips hidden tabs
  const tasks = [];
  let paused = false, timer = null;
  const pauseBtn = document.getElementById("pause-btn");
  IDS.onRefresh = (fn) => tasks.push(fn);
  IDS.refreshNow = async function () {
    // Sections are rebuilt on every poll, which briefly shrinks the page and makes the
    // browser clamp the scroll position. Remember it and put it back afterwards.
    const keepY = window.scrollY;
    const restore = () => { if (Math.abs(window.scrollY - keepY) > 1) window.scrollTo(0, keepY); };
    try {
      const hl = await IDS.api.get("/api/health");
      IDS.applyHealth(hl);
      IDS.health = hl;
      await Promise.all(tasks.map((fn) => fn(hl)));
      lastOk = Date.now(); agoEl.textContent = "0 s ago";
      IDS.clearError();
      restore(); requestAnimationFrame(restore);
    } catch (e) {
      IDS.setState("down");
      IDS.showError("Can't reach the dashboard server. " + e.message + ". The numbers on screen may be out of date.");
    }
  };
  function schedule() {
    clearInterval(timer);
    timer = setInterval(() => { if (!paused && !document.hidden) IDS.refreshNow(); }, IDS.refreshMs);
  }
  pauseBtn.addEventListener("click", () => {
    paused = !paused;
    pauseBtn.setAttribute("aria-pressed", String(paused));
    pauseBtn.textContent = paused ? "Resume refresh" : "Pause refresh";
    if (!paused) IDS.refreshNow();
  });
  IDS.start = () => { IDS.refreshNow(); schedule(); };

  // ---- theme toggle (kept per browser tab, not in localStorage)
  const themeBtn = document.getElementById("theme-toggle");
  themeBtn.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { sessionStorage.setItem("ids-theme", next); } catch (e) {}
    document.dispatchEvent(new Event("themechange"));
  });

  // ---- URL state helpers (selected range / filters survive refresh)
  IDS.urlParams = () => new URLSearchParams(location.search);
  IDS.setUrl = (params) => {
    const q = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => { if (v) q.set(k, v); });
    history.replaceState(null, "", location.pathname + (q.toString() ? "?" + q : ""));
  };

  // ---- charts
  IDS.charts = {};
  IDS.chart = function (key, canvas, config) {
    if (!window.Chart) return null;
    Chart.defaults.animation = IDS.reducedMotion ? false : { duration: 250 };
    Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
    Chart.defaults.color = IDS.cssVar("--muted");
    Chart.defaults.borderColor = IDS.cssVar("--border");
    const old = IDS.charts[key];
    if (old) { old.data = config.data; old.options = config.options; old.update("none"); return old; }
    return (IDS.charts[key] = new Chart(canvas, config));
  };
  document.addEventListener("themechange", () => IDS.refreshNow());
})();
