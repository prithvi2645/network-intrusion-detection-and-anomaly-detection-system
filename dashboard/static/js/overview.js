// Overview page: KPIs, timeline, attack types, recent alerts, rule-based vs ML.
(function () {
  const { h, $, clear } = IDS;
  const RECENT_LIMIT = 10;
  const RANGE_NAMES = { "5m": "last 5 minutes", "15m": "last 15 minutes", "1h": "last hour", all: "all time" };
  let range = IDS.urlParams().get("range");
  if (!RANGE_NAMES[range]) range = "1h";
  const seg = $("#range-seg");

  function syncSeg() {
    seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.range === range)));
  }
  seg.addEventListener("click", (e) => {
    const b = e.target.closest("button[data-range]");
    if (!b) return;
    range = b.dataset.range; syncSeg(); IDS.setUrl({ range: range === "1h" ? "" : range }); IDS.refreshNow();
  });
  syncSeg();

  IDS.mountInfo("tl-info", "Number of alerts in each time slot, stacked by attack type. Empty slots are kept so quiet periods show as gaps. Slot size is chosen automatically from the range.", "alerts over time");
  IDS.mountInfo("mix-info", "How many alerts of each attack type were raised in the selected range. Bars start at zero.", "attack types");
  IDS.mountInfo("det-info", "Compares the rule-based detector with the ML detector, and which source IPs each one flagged.", "detector comparison");

  // ---- KPI cards
  function kpi(el, label, tip, value, caption, extra) {
    el.classList.remove("skeleton"); clear(el);
    el.append(h("div", { class: "kpi-label" }, label, IDS.info(tip, label)),
      h("div", { class: "kpi-value" }, value), h("p", { class: "kpi-caption", text: caption }));
  }
  function renderKpis(s) {
    const k = (n) => $('[data-kpi="' + n + '"]');
    kpi(k("total"), "Total alerts", "Number of alerts logged in the selected time range.",
      IDS.num(s.total), s.total ? "Alerts in the " + RANGE_NAMES[range] + "." : "Nothing raised in the " + RANGE_NAMES[range] + ".");
    const diff = s.last_minute - s.previous_minute;
    const trend = s.last_minute === 0 && s.previous_minute === 0 ? "No alerts in either minute"
      : diff > 0 ? "▲ " + diff + " more than the minute before" : diff < 0 ? "▼ " + (-diff) + " fewer than the minute before" : "Same as the minute before";
    kpi(k("minute"), "Alerts in the last minute", "Alerts in the last 60 seconds compared with the 60 seconds before that. It ignores the range selector.",
      IDS.num(s.last_minute), trend, null);
    if (diff > 0) $(".kpi-caption", k("minute")).classList.add("trend-up");
    kpi(k("sources"), "Sources flagged", "Number of different source IP addresses that raised at least one alert.",
      IDS.num(s.unique_sources), s.unique_sources ? "Different machines flagged." : "No sources flagged.");
    const top = s.top_source;
  }

  // ---- timeline
  function renderTimeline(tl) {
    const buckets = tl.buckets;
    const total = buckets.reduce((a, b) => a + b.total, 0);
    const long = tl.bucket_seconds >= 3600;
    const labels = buckets.map((b) => (long ? b.label.slice(5, 16) : b.label.slice(11, tl.bucket_seconds < 60 ? 19 : 16)));
    const datasets = tl.types.map((t) => ({
      label: IDS.attack(t).label, backgroundColor: IDS.color(t), stack: "a",
      data: buckets.map((b) => b.counts[t] || 0), borderWidth: 0,
    }));
    $("#tl-summary").textContent = total + " alerts in the " + RANGE_NAMES[range] + ", in slots of " + tl.bucket_seconds + " seconds.";
    IDS.chart("timeline", $("#timeline-chart"), {
      type: "bar", data: { labels, datasets },
      options: {
        responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
        scales: {
          x: { stacked: true, title: { display: true, text: "Time (host local, " + tl.bucket_seconds + " s per bar)" }, ticks: { maxTicksLimit: 10, autoSkip: true } },
          y: { stacked: true, beginAtZero: true, title: { display: true, text: "Alerts per bar" }, ticks: { precision: 0 } },
        },
        plugins: { legend: { position: "bottom" } },
      },
    });
  }

  // ---- breakdown
  function renderBreakdown(s) {
    const box = $("#breakdown"); clear(box);
    const rows = Object.entries(s.by_type).sort((a, b) => b[1] - a[1]);
    if (!rows.length) { box.append(IDS.empty("No alerts in this range", "Start the IDS and run a test, or use --demo.")); return; }
    const max = rows[0][1];
    const list = h("ul", { class: "bars" });
    rows.forEach(([t, n]) => {
      const a = IDS.attack(t);
      const fill = h("div", { class: "bar-fill t-" + a.key });
      fill.style.width = (n / max * 100) + "%";
      list.append(h("li", { class: "bar-row" },
        h("span", {}, h("span", { class: "t-" + a.key, "aria-hidden": "true", text: a.glyph + " " }), a.label),
        h("div", { class: "bar-track", "aria-hidden": "true" }, fill),
        h("strong", { class: "num", text: IDS.num(n) })));
    });
    box.append(list);
  }

  // ---- recent alerts (rebuilt from the server on every refresh, newest first)
  let recentSeenId = null;
  function renderRecent(d) {
    const box = $("#recent"); clear(box);
    if (!d.alerts.length) { box.append(IDS.empty("No alerts yet", "Start the IDS and run a test, or use --demo.")); return; }
    const head = ["Time", "Source IP", "Attack type", "Detector", "Severity"];
    const rows = d.alerts.map((a) => [a.time, h("span", { class: "mono", text: a.source_ip }), IDS.attackBadge(a.attack_type), IDS.detBadge(a.detector), IDS.sevBadge(a.severity)]);
    const table = IDS.table(head, rows, { caption: "Most recent alerts, newest first, host local time" });
    // Rows written since the previous refresh get a brief highlight; nothing to click.
    const trs = table.querySelectorAll("tbody tr");
    d.alerts.forEach((a, i) => { if (recentSeenId !== null && a.id > recentSeenId) trs[i].classList.add("row-new"); });
    recentSeenId = d.latest_id;
    box.append(h("div", { class: "table-wrap" }, table));
  }

  // ---- detector comparison (compact) + link to the model page
  function renderDetectors(d) {
    const box = $("#detectors"); clear(box);
    const rule = d.totals.rule || 0, ml = d.totals.ml || 0;
    if (!rule && !ml) { box.append(IDS.empty("No alerts to compare yet", "Both detectors show here once they raise alerts.")); }
    else {
      const max = Math.max(rule, ml, 1);
      const row = (label, n, cls) => h("li", { class: "bar-row" }, h("span", { text: label }),
        h("div", { class: "bar-track", "aria-hidden": "true" }, (() => { const f = h("div", { class: "bar-fill " + cls }); f.style.width = (n / max * 100) + "%"; return f; })()),
        h("strong", { class: "num", text: IDS.num(n) }));
      box.append(h("ul", { class: "bars" }, row("Rule-based", rule, "t-port_scan"), row("ML", ml, "t-icmp_flood")));
      box.append(h("p", { class: "muted", text: d.has_ml
        ? "Flagged by both: " + d.both.length + " · Rule only: " + d.rule_only.length + " · ML only: " + d.ml_only.length
        : "The ML detector has not raised any alerts yet." }));
    }
    const link = $("#ml-link");
    if (!link.firstChild) link.append(h("a", { class: "btn", href: "/models" }, "See how the ML model was chosen"));
  }

  $("#clear-alerts").addEventListener("click", async () => {
    if (!confirm("Clear all alerts from the dashboard? The log file is kept; only alerts raised from now on will show.")) return;
    try { await IDS.api.post("/api/alerts/clear", "clear-alerts"); location.reload(); }
    catch (e) { alert("Could not clear alerts: " + e.message); }
  });

  IDS.onRefresh(async (hl) => {
    const rangeP = { range };
    await Promise.all([
      IDS.api.get("/api/summary", rangeP).then((s) => { renderKpis(s); renderBreakdown(s); }),
      IDS.api.get("/api/timeline", rangeP).then(renderTimeline),
      IDS.api.get("/api/alerts", { range: "all", sort: "time", order: "desc", limit: RECENT_LIMIT }).then(renderRecent),
      IDS.api.get("/api/detectors", { range: "all" }).then(renderDetectors),
    ]);
  });
  IDS.start();
})();
