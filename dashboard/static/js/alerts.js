// Alerts page: filters, sortable table, pagination, detail drawer. The table refreshes
// itself on every poll, so new alerts appear as rows without any click.
(function () {
  const { h, $, clear } = IDS;
  const PAGE = 25;
  const q = IDS.urlParams();
  const state = {
    type: q.get("type") || "", detector: q.get("detector") || "", ip: q.get("ip") || "",
    range: q.get("range") || "all", sort: q.get("sort") || "time", order: q.get("order") || "desc",
    offset: parseInt(q.get("offset") || "0", 10) || 0,
  };
  let fresh = IDS.freshness(), freshKey = null, lastRows = [], opener = null, loading = false, again = false;
  const NAMES = { type: "Type", detector: "Detector", ip: "Source IP", range: "Range" };
  const RANGE = { "5m": "Last 5 min", "15m": "Last 15 min", "1h": "Last hour" };
  const DET = { rule: "Rule-based", ml: "ML" };

  IDS.mountInfo("sev-info", "Severity is calculated by the detection engine when the alert is raised, from how far the traffic exceeded the detection threshold and how fast it arrived (as a multiple of the threshold: under 5× Low, 5× Medium, 25× High, 100× or more Critical). ML alerts are rated from the model's confidence, capped at High. Older alerts without a stored severity fall back to observed ÷ threshold or show as Unrated.", "severity");

  const params = (extra) => Object.assign({ type: state.type, detector: state.detector, ip: state.ip.trim(),
    range: state.range === "all" ? "" : state.range, sort: state.sort, order: state.order }, extra || {});
  const filterParams = () => ({ type: state.type, detector: state.detector, ip: state.ip.trim(), range: state.range });

  function syncControls() {
    $("#f-type").value = state.type; $("#f-detector").value = state.detector;
    $("#f-ip").value = state.ip; $("#f-range").value = state.range;
    document.querySelectorAll("th[aria-sort]").forEach((th) => {
      const key = th.querySelector(".sort").dataset.sort;
      th.setAttribute("aria-sort", key === state.sort ? (state.order === "asc" ? "ascending" : "descending") : "none");
    });
    const chips = $("#chips"); clear(chips);
    [["type", state.type && IDS.attack(state.type).label], ["detector", DET[state.detector]],
     ["ip", state.ip.trim() && state.ip.trim()], ["range", state.range !== "all" && RANGE[state.range]]].forEach(([k, label]) => {
      if (!label) return;
      chips.append(h("span", { class: "chip" }, NAMES[k] + ": " + label,
        h("button", { type: "button", "aria-label": "Remove filter " + NAMES[k], text: "×",
          on: { click: () => { state[k] = k === "range" ? "all" : ""; state.offset = 0; load(true); } } })));
    });
    $("#export-link").href = "/export/alerts.csv?" + new URLSearchParams(Object.entries(params()).filter(([, v]) => v)).toString();
    IDS.setUrl(Object.assign(params(), { offset: state.offset || "", range: state.range === "all" ? "" : state.range }));
  }

  function ratioCell(a) {
    if (a.observed_value === null || a.threshold === null) return h("span", { class: "muted", text: "n/a (no threshold)" });
    const bar = h("span", { class: "ratio", "aria-hidden": "true" }, h("i"));
    bar.firstChild.style.width = Math.min(100, Math.log10(Math.max(a.ratio, 1) + 1) / 2 * 100) + "%";
    return h("span", {}, IDS.num(a.observed_value) + " vs " + IDS.num(a.threshold), bar);
  }

  function render(data) {
    const body = $("#alerts-body"); clear(body);
    lastRows = data.alerts;
    data.alerts.forEach((a) => {
      const isNew = fresh.isNew(a);
      const btn = h("button", { class: "row-btn", type: "button", "aria-label": "Open details for the alert at " + a.time + " from " + a.source_ip, text: a.time });
      btn.addEventListener("click", (e) => { e.stopPropagation(); openDrawer(a, btn); });
      const tr = h("tr", { class: "clickable" + (isNew ? " row-new" : "") },
        h("td", {}, btn),
        h("td", {}, h("span", { class: "mono", text: a.source_ip })),
        h("td", {}, h("span", { class: "with-new" }, IDS.attackBadge(a.attack_type), isNew ? IDS.newBadge() : null)), h("td", {}, IDS.detBadge(a.detector)),
        h("td", {}, ratioCell(a)), h("td", {}, IDS.sevBadge(a.severity)));
      tr.addEventListener("click", () => openDrawer(a, btn));
      body.append(tr);
    });
    const empty = $("#alerts-empty"); clear(empty);
    $("#alerts-table").parentElement.hidden = !data.alerts.length;
    if (!data.alerts.length) {
      const filtered = state.type || state.detector || state.ip.trim() || state.range !== "all";
      empty.append(filtered ? IDS.empty("No alerts match these filters", "Try a wider time range or clear the filters.")
        : IDS.empty("No alerts yet", "Start the IDS and run a test, or use --demo."));
    }
    const from = data.total ? data.offset + 1 : 0, to = data.offset + data.alerts.length;
    $("#page-info").textContent = "Showing " + from + "–" + to + " of " + IDS.num(data.total);
    $("#prev").disabled = data.offset <= 0; $("#next").disabled = to >= data.total;
  }

  async function load() {
    if (loading) { again = true; return; }   // one request at a time; re-run once it ends
    loading = true;
    syncControls();
    try {
      const data = await IDS.api.get("/api/alerts", params({ limit: PAGE, offset: state.offset, range: state.range }));
      if (state.offset >= data.total && state.offset > 0) { state.offset = 0; again = true; return; }
      const key = JSON.stringify([state.type, state.detector, state.ip, state.range, state.offset, state.sort, state.order]);
      if (key !== freshKey) { fresh = IDS.freshness(); freshKey = key; }   // new view: nothing on it is "new" yet
      fresh.observe(data.alerts);
      render(data);
      IDS.clearError();
    } catch (e) {
      IDS.showError("Couldn't load alerts. " + e.message, () => load());
    } finally { loading = false; if (again) { again = false; load(); } }
  }

  // Every poll re-reads the table from the server (newest first). New alerts simply
  // appear at the top; the whole table is replaced, never appended to, so a refresh
  // cannot duplicate a row. Paused while the detail drawer is open so it doesn't jump.
  IDS.onRefresh(() => { if (drawer.hidden) return load(); });

  // ---- controls
  const onChange = (id, key) => $(id).addEventListener("change", (e) => { state[key] = e.target.value; state.offset = 0; load(true); });
  onChange("#f-type", "type"); onChange("#f-detector", "detector"); onChange("#f-range", "range");
  let deb = null;
  $("#f-ip").addEventListener("input", (e) => {
    clearTimeout(deb); deb = setTimeout(() => { state.ip = e.target.value; state.offset = 0; load(true); }, 300);
  });
  $("#filters").addEventListener("submit", (e) => e.preventDefault());
  $("#clear-filters").addEventListener("click", () => {
    Object.assign(state, { type: "", detector: "", ip: "", range: "all", offset: 0 }); load(true);
  });
  document.querySelectorAll(".sort").forEach((b) => b.addEventListener("click", () => {
    const key = b.dataset.sort;
    state.order = state.sort === key && state.order === "desc" ? "asc" : "desc"; state.sort = key; state.offset = 0; load(true);
  }));
  $("#prev").addEventListener("click", () => { state.offset = Math.max(0, state.offset - PAGE); load(true); });
  $("#next").addEventListener("click", () => { state.offset += PAGE; load(true); });

  // ---- drawer with focus trap
  const drawer = $("#drawer"), backdrop = $("#backdrop");
  function why(a) {
    const w = a.window_sec ? " in a " + IDS.num(a.window_sec) + " s window" : "";
    if (a.observed_value === null || a.threshold === null) {
      return a.detector === "ml" ? "The machine-learning detector flagged this source's traffic pattern as unusual. ML alerts have no counter threshold, so there is no number to compare."
        : "The " + a.detector + " detector raised this alert but did not record the value or threshold.";
    }
    const what = { port_scan: "Distinct destination ports contacted by this source", syn_flood: "SYN packets from this source",
      icmp_flood: "ICMP echo requests from this source" }[a.attack_type] || "The monitored counter for this source";
    return what + " reached " + IDS.num(a.observed_value) + w + ", above the threshold of " + IDS.num(a.threshold) + ".";
  }
  function openDrawer(a, from) {
    opener = from; const t = IDS.attack(a.attack_type);
    const b = $("#drawer-body"); clear(b);
    const dl = h("dl", {}, [
      ["Time (host local)", a.time], ["Source IP", h("span", { class: "mono", text: a.source_ip })],
      ["Attack type", IDS.attackBadge(a.attack_type)], ["Detector", IDS.detBadge(a.detector)],
      ["Observed value", a.observed_value === null ? "not recorded" : IDS.num(a.observed_value)],
      ["Threshold", a.threshold === null ? "not recorded" : IDS.num(a.threshold)],
      ["Window", a.window_sec === null ? "not recorded" : IDS.num(a.window_sec) + " s"],
      ["Severity", IDS.sevBadge(a.severity)], ["Ratio", a.ratio === null ? "n/a" : IDS.dec(a.ratio) + "× threshold"],
    ].flatMap(([k, v]) => [h("dt", { text: k }), h("dd", {}, v)]));
    b.append(dl, h("div", { class: "callout" }, h("strong", { text: "What is this? " }), t.about),
      h("div", { class: "callout" }, h("strong", { text: "Why it fired. " }), why(a)),
      h("button", { class: "btn", type: "button", text: "Filter by this source",
        on: { click: () => { closeDrawer(false); state.ip = a.source_ip; state.offset = 0; load(true); $("#f-ip").focus(); } } }));
    drawer.hidden = false; backdrop.hidden = false;
    $("#drawer-close").focus();
  }
  function closeDrawer(restore) {
    drawer.hidden = true; backdrop.hidden = true;
    if (restore !== false && opener) opener.focus();
  }
  $("#drawer-close").addEventListener("click", () => closeDrawer());
  backdrop.addEventListener("click", () => closeDrawer());
  document.addEventListener("keydown", (e) => {
    if (drawer.hidden) return;
    if (e.key === "Escape") { closeDrawer(); return; }
    if (e.key !== "Tab") return;
    const f = [...drawer.querySelectorAll("button, a[href], input, select")].filter((x) => !x.disabled);
    if (!f.length) return;
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });

  load();
  IDS.start();
})();
