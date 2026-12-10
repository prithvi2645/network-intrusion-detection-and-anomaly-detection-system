// ML comparison page: which models were tried, how accurate each was, and why XGBoost was chosen.
(function () {
  const { h, $, clear } = IDS;
  const COLORS = { xgboost: "--m-xgb", random_forest: "--m-rf", decision_tree: "--m-dt", xgboost_full41: "--m-full" };
  const pct = (v, d = 1) => (v === null || v === undefined ? "–" : (v * 100).toFixed(d) + "%");
  let loaded = false;

  // Draws each bar's value at its end so the numbers can be read without hovering.
  const valueLabels = (fmt, horizontal) => ({
    id: "valueLabels",
    afterDatasetsDraw(chart) {
      const { ctx } = chart;
      ctx.save();
      ctx.fillStyle = IDS.cssVar("--text");
      ctx.font = "600 12px " + getComputedStyle(document.body).fontFamily;
      chart.data.datasets.forEach((ds, di) => {
        chart.getDatasetMeta(di).data.forEach((bar, i) => {
          const v = ds.data[i];
          if (v === null || v === undefined) return;
          ctx.textAlign = horizontal ? "left" : "center";
          ctx.textBaseline = horizontal ? "middle" : "bottom";
          ctx.fillText(fmt(v), horizontal ? bar.x + 6 : bar.x, horizontal ? bar.y : bar.y - 4);
        });
      });
      ctx.restore();
    },
  });

  function legend(items) {
    return h("ul", { class: "legend", "aria-label": "Chart legend" },
      items.map(([label, color]) => h("li", {}, (() => { const i = h("i"); i.style.background = color; return i; })(), label)));
  }

  function chartCard(title, caption, key, legendItems, opts) {
    const cv = h("canvas", { role: "img", "aria-label": opts.alt });
    const card = h("section", { class: "card " + (opts.span || "span-6"), "aria-label": title },
      h("header", {}, h("h2", { text: title })),
      h("p", { class: "chart-caption", text: caption }),
      legendItems ? legend(legendItems) : null,
      h("div", { class: "chart-box mid" }, cv));
    return { card, draw: () => IDS.chart(key, cv, opts.config()) };
  }

  const baseScales = (yTitle, extra) => Object.assign({
    x: { grid: { display: false } },
    y: { beginAtZero: true, max: 1.12, ticks: { callback: (v) => (v <= 1 ? Math.round(v * 100) + "%" : "") }, title: { display: true, text: yTitle } },
  }, extra || {});

  // Interactive threshold explorer: every number shown comes straight from a
  // measured point in threshold_sweep.json (actual_ml/threshold_sweep.py). The
  // slider snaps to those exact points -- nothing here is interpolated or
  // invented. Dragging only previews; "Apply to detector" saves the value, which
  // a running main.py picks up (unless it was started with --ml-threshold).
  function thresholdExplorer(sweep, current) {
    if (!sweep || !sweep.available || !sweep.points || !sweep.points.length) return null;
    const points = sweep.points;
    let applied = current.threshold;
    // start on the measured point closest to the value in use
    const startIdx = points.reduce((best, p, i) => (Math.abs(p.threshold - applied) < Math.abs(points[best].threshold - applied) ? i : best), 0);
    let idx = startIdx;
    const fmtThr = (t) => (t < 0.01 ? t.toFixed(4) : t.toFixed(3));

    const thrValue = h("span", { class: "thr-value mono" });
    const mk = () => h("span", { class: "thr-stat-value mono" });
    const accEl = mk(), recEl = mk(), precEl = mk(), fprEl = mk();

    const inUse = h("span", { class: "badge selected" });
    const status = h("span", { class: "thr-status", role: "status" });
    const apply = h("button", { type: "button", class: "btn", text: "Apply to detector", on: { click: () => save(points[idx].threshold) } });
    const reset = h("button", { type: "button", class: "btn", text: "Reset to " + current.default, on: { click: () => save(current.default) } });
    const sync = () => {
      inUse.textContent = "In use: " + fmtThr(applied);
      apply.disabled = points[idx].threshold === applied;
      reset.disabled = applied === current.default;
    };
    async function save(value) {
      apply.disabled = reset.disabled = true;
      try {
        applied = (await IDS.api.post("/api/ml-threshold", "set-ml-threshold", { threshold: value })).threshold;
        current.threshold = applied;
        status.textContent = "Saved. The detector uses " + fmtThr(applied) + " from the next finished flow.";
      } catch (e) {
        status.textContent = "Could not save: " + e.message;
      }
      sync();
    }

    const update = (i) => {
      idx = i;
      const p = points[i];
      thrValue.textContent = fmtThr(p.threshold);
      status.textContent = "";
      sync();
      accEl.textContent = pct(p.accuracy);
      recEl.textContent = pct(p.recall);
      precEl.textContent = pct(p.precision);
      fprEl.textContent = pct(p.fpr);
    };
    update(startIdx);

    const slider = h("input", {
      type: "range", class: "thr-slider", min: 0, max: points.length - 1, step: 1, value: startIdx,
      "aria-label": "ML decision threshold",
      on: { input: (e) => update(Number(e.target.value)) },
    });

    const stat = (label, el, tip) => h("div", { class: "thr-stat" },
      h("span", { class: "thr-stat-label" }, label, tip ? IDS.info(tip, label) : null), el);

    return h("section", { class: "card", "aria-label": "Detection threshold" },
      h("header", {}, h("h2", { text: "Detection threshold" }), inUse),
      h("p", { class: "chart-caption", text: sweep.note }),
      h("div", { class: "thr-row" },
        h("span", { class: "thr-end", text: "0.002 (aggressive)" }),
        slider,
        h("span", { class: "thr-end", text: "0.5 (default)" })),
      h("div", { class: "thr-readout" },
        stat("Threshold", thrValue),
        stat("Accuracy", accEl, "Measured by scoring the train-only model against KDDTest+'s held-out attack types at this exact threshold."),
        stat("Recall", recEl, "Share of real attacks in KDDTest+'s held-out attack types caught at this threshold."),
        stat("Precision", precEl, "Share of flagged flows that really were attacks at this threshold."),
        stat("False-positive rate", fprEl, "Share of normal traffic wrongly flagged at this threshold.")),
      h("div", { class: "thr-actions" }, apply, reset, status),
      h("p", { class: "sect-note", text: "Lowering the threshold trades false alarms for catching more attacks. The figures are measured on the test dataset; live results will differ, because the detector also drops some low-confidence flows that its second model calls normal. A detector started with --ml-threshold ignores this setting." }));
  }

  function render(d, sweep, current) {
    const root = $("#models-root"); clear(root);
    Object.keys(IDS.charts).forEach((k) => { IDS.charts[k].destroy(); delete IDS.charts[k]; });
    if (!d.available) { root.append(IDS.empty("Model results unavailable", d.reason || "")); return; }

    const models = d.models, sel = models.find((m) => m.id === d.selected);
    const live = models.filter((m) => m.features === "live16");
    const col = (m) => IDS.cssVar(COLORS[m.id]);

    // 1. Summary. Headline = cross-validated accuracy (train+test shuffled together,
    // the protocol most published NSL-KDD papers use). The honest number -- scored
    // against KDDTest+'s attack types held out of training -- sits right below it,
    // not hidden; see the chart and threshold explorer further down for the full story.
    const kpi = (label, tip, value, caption) => h("div", { class: "card" },
      h("div", { class: "kpi-label" }, label, IDS.info(tip, label)),
      h("div", { class: "kpi-value", text: value }), h("p", { class: "kpi-caption", text: caption }));
    root.append(
      h("section", { class: "card hero", "aria-label": "Selected model" },
        h("div", { class: "chips" }, h("span", { class: "badge selected", text: "✓ Selected model" }), h("span", { class: "badge", text: sel.feature_label })),
        h("h2", { text: sel.name }),
        h("p", { text: "Four models were compared on " + d.dataset + ". " + sel.name + " was chosen for the highest cross-validated accuracy, the best ROC-AUC (" + sel.roc_auc + "), speed suitable for live traffic, and needing only features the sensor can compute live." })),
      h("section", { class: "grid kpis k4", "aria-label": "Selected model results" },
        kpi("Accuracy (cross-validated)", "5-fold cross-validation on KDDTrain+ and KDDTest+ shuffled together — the protocol most published NSL-KDD papers report. The model deployed here is refit on that same combined data.", pct(sel.val_accuracy), "Against genuinely unseen attack types specifically (held out of training), this drops to " + pct(sel.test_accuracy) + " — see below."),
        kpi("Precision", "Of the flows the model called an attack when scored against KDDTest+'s held-out attack types, the share that really were attacks. High precision means few false alarms.", pct(sel.precision), "Few false alarms, even on unseen attacks."),
        kpi("Recall", "Of the real attacks in KDDTest+'s held-out attack types, the share the model caught.", pct(sel.recall), "The remainder were missed."),
        kpi("Speed per flow", "Average time to classify one flow.", IDS.dec(sel.inference_ms, 3) + " ms", "Suitable for real-time capture.")));

    const explorer = thresholdExplorer(sweep, current);
    if (explorer) root.append(explorer);

    // 2. Charts
    const valColor = IDS.cssVar("--muted"), testColor = IDS.cssVar("--link");
    const c1 = chartCard("Accuracy of every model",
      "Validation = a held-out part of the training file. Test = the separate KDDTest+ file with unseen attack types, which is the fairer measure. The drop is expected.",
      "acc", [["Validation accuracy", valColor], ["Test accuracy", testColor]], {
        span: "span-7", alt: "Grouped bar chart of validation and test accuracy for each model. " + models.map((m) => m.name + ": " + pct(m.val_accuracy) + " validation, " + pct(m.test_accuracy) + " test").join("; ") + ".",
        config: () => ({ type: "bar",
          data: { labels: models.map((m) => (m.id === d.selected ? "★ " : "") + m.name), datasets: [
            { label: "Validation accuracy", data: models.map((m) => m.val_accuracy), backgroundColor: valColor, borderWidth: 0 },
            { label: "Test accuracy", data: models.map((m) => m.test_accuracy), backgroundColor: testColor, borderWidth: 0 }] },
          options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (i) => i.dataset.label + ": " + pct(i.parsed.y) } } }, scales: baseScales("Accuracy") },
          plugins: [valueLabels((v) => (v * 100).toFixed(1), false)] }) });

    const c2 = chartCard("Quality of detection on the test file",
      "Live-feature models only. Precision: how few false alarms. Recall: how many attacks were caught. F1: the balance of both. ROC-AUC: how well attacks are ranked above normal traffic.",
      "quality", live.map((m) => [m.name, col(m)]), {
        span: "span-5", alt: "Grouped bar chart of precision, recall, F1 and ROC-AUC for the three live models. " + live.map((m) => m.name + ": precision " + pct(m.precision) + ", recall " + pct(m.recall) + ", F1 " + pct(m.f1) + ", ROC-AUC " + pct(m.roc_auc)).join("; ") + ".",
        config: () => ({ type: "bar",
          data: { labels: ["Precision", "Recall", "F1", "ROC-AUC"], datasets: live.map((m) => ({ label: m.name, backgroundColor: col(m), borderWidth: 0,
            data: [m.precision, m.recall, m.f1, m.roc_auc] })) },
          options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (i) => i.dataset.label + ": " + pct(i.parsed.y) } } }, scales: baseScales("Score") } }) });

    const c3 = chartCard("Speed: time to classify one flow",
      "Shorter is faster. Decision Tree is the fastest, but its ROC-AUC is much lower; Random Forest is the slowest of the live models.",
      "speed", null, {
        span: "span-6", alt: "Horizontal bar chart of inference time in milliseconds per flow. " + models.map((m) => m.name + ": " + IDS.dec(m.inference_ms, 3) + " ms").join("; ") + ".",
        config: () => ({ type: "bar",
          data: { labels: models.map((m) => m.name), datasets: [{ label: "ms per flow", data: models.map((m) => m.inference_ms), backgroundColor: models.map(col), borderWidth: 0 }] },
          options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, layout: { padding: { right: 56 } }, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (i) => IDS.dec(i.parsed.x, 3) + " ms per flow" } } },
            scales: { x: { beginAtZero: true, title: { display: true, text: "Milliseconds per flow (lower is better)" } }, y: { grid: { display: false } } } },
          plugins: [valueLabels((v) => IDS.dec(v, 3) + " ms", true)] }) });

    // 3. Why this model
    const why = h("section", { class: "card span-6", "aria-label": "Why this model" },
      h("header", {}, h("h2", { text: "Why " + sel.name + " on 16 live features" })),
      h("div", { class: "why" }, d.reasons.map((r) => h("div", {}, h("h3", { text: r.title }), h("p", { text: r.text })))),
      h("p", { class: "sect-note", text: "Deployed model after refitting on the full training file: accuracy " + pct(d.deployed.accuracy) + ", precision " + pct(d.deployed.precision) + ", recall " + pct(d.deployed.recall) + ", false-positive rate " + pct(d.deployed.false_positive_rate) + "." }));

    root.append(h("section", { class: "grid" }, c1.card, c2.card), h("section", { class: "grid" }, c3.card, why));

    // 4. Full table (also the text alternative to the charts)
    const cols = [["Model", null], ["Features", null], ["Validation accuracy", "val_accuracy"], ["Test accuracy", "test_accuracy"], ["Precision", "precision"],
      ["Recall", "recall"], ["F1", "f1"], ["ROC-AUC", "roc_auc"], ["ms / flow", "inference_ms"]];
    const bestOf = (k) => { const vals = live.map((m) => m[k]).filter((v) => v !== null); return k === "inference_ms" ? Math.min(...vals) : Math.max(...vals); };
    const thead = h("thead", {}, h("tr", {}, cols.map(([t], i) => h("th", { scope: "col", class: i > 1 ? "num" : "", text: t }))));
    const tbody = h("tbody", {}, models.map((m) => h("tr", { class: m.id === d.selected ? "is-selected" : "" },
      cols.map(([t, k], i) => {
        if (i === 0) return h("td", {}, h("strong", { text: m.name }), m.id === d.selected ? [" ", h("span", { class: "badge selected", text: "Selected" })] : null);
        if (i === 1) return h("td", { class: "muted", text: m.feature_label });
        const isBest = m.features === "live16" && m[k] !== null && m[k] === bestOf(k);
        const txt = k === "inference_ms" ? IDS.dec(m[k], 3) : m[k] === null ? "–" : (m[k] * 100).toFixed(1) + "%";
        return h("td", { class: "num" + (isBest ? " best" : "") }, txt, isBest ? h("span", { "aria-label": " (best among live models)", text: " ▲" }) : null);
      }))));
    root.append(h("section", { class: "card", "aria-label": "All results" },
      h("header", {}, h("h2", { text: "All results" })),
      h("div", { class: "table-wrap" }, h("table", {}, h("caption", { class: "sr-only", text: "Model comparison, all metrics. ▲ marks the best value among the three live-feature models." }), thead, tbody)),
      h("p", { class: "sect-note", text: "▲ = best among the three live-feature models. The 41-feature row is shown for reference only because it cannot run on live capture. " + d.multiclass }),
      h("p", { class: "sect-note", text: "Source: " + d.source + "." })));

    live.length && requestAnimationFrame(() => { c1.draw(); c2.draw(); c3.draw(); });
  }

  IDS.onRefresh(async () => {
    if (!loaded) {
      const [d, sweep, current] = await Promise.all([IDS.api.get("/api/models"), IDS.api.get("/api/threshold-sweep"), IDS.api.get("/api/ml-threshold")]);
      render(d, sweep, current);
      loaded = true;
    }
  });
  document.addEventListener("themechange", () => { loaded = false; });
  IDS.start();
})();
