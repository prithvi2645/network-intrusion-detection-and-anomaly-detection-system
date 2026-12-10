"""IDS dashboard (Flask). Run:  python -m dashboard.app [--demo]

This app reads the IDS log files and never writes to alerts.csv or the rule
thresholds. It writes only two small files next to the log: the 'Clear alerts'
hide-before time and the ML decision threshold ('Apply to detector' on the Models
page). It never sends or scans network traffic.
"""
from __future__ import annotations

import argparse
import os
import time

from flask import Flask, Response, jsonify, render_template, request

import ml_detector as mld
from dashboard import services as sv

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; "
       "frame-ancestors 'none'")


def create_app(paths: sv.Paths, demo: bool = False, refresh_seconds: float = 3.0) -> Flask:
    app = Flask(__name__)

    def arg(name, default=""):
        return str(request.args.get(name, default)).strip()

    def rng(default):
        r = arg("range", default)
        return r if r in sv.RANGES else default

    def alert_args(default_range="all"):
        return {"range": rng(default_range), "type": arg("type"), "detector": arg("detector"),
                "ip": arg("ip"), "sort": arg("sort", "time"), "order": arg("order", "desc"),
                "limit": arg("limit", sv.DEFAULT_PAGE), "offset": arg("offset", 0)}

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith(("/api/", "/export/")):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def page(template, tab):
        return render_template(template, tab=tab, demo=demo, refresh=refresh_seconds)

    @app.get("/")
    def overview():
        return page("overview.html", "overview")

    @app.get("/alerts")
    def alerts_page():
        return page("alerts.html", "alerts")

    @app.get("/models")
    def models_page():
        return page("models.html", "models")

    def rows():
        return sv.visible_alerts(paths)["rows"]

    @app.post("/api/alerts/clear")
    def api_clear_alerts():
        # Custom header = same-origin only (cross-site pages cannot send it without a CORS preflight).
        if request.headers.get("X-IDS-Action") != "clear-alerts":
            return jsonify({"error": "forbidden"}), 403
        now = time.time()
        sv.set_cleared_at(paths, now)
        return jsonify({"cleared_at": now})

    @app.get("/api/health")
    def api_health():
        return jsonify(sv.health(paths, time.time(), demo, refresh_seconds))

    @app.get("/api/summary")
    def api_summary():
        return jsonify(sv.summary(rows(), time.time(), rng("1h")))

    @app.get("/api/timeline")
    def api_timeline():
        return jsonify(sv.timeline(rows(), time.time(), rng("1h")))

    @app.get("/api/alerts")
    def api_alerts():
        return jsonify(sv.query_alerts(rows(), time.time(), alert_args()))

    @app.get("/api/sources")
    def api_sources():
        return jsonify(sv.sources(rows(), time.time(), rng("1h"), arg("limit", 5)))

    @app.get("/api/detectors")
    def api_detectors():
        return jsonify(sv.detectors(rows(), time.time(), rng("all")))

    @app.get("/api/thresholds")
    def api_thresholds():
        return jsonify(sv.thresholds_info(paths.thresholds))

    @app.get("/api/evaluation")
    def api_evaluation():
        return jsonify(sv.evaluation(paths.alerts, paths.labels))

    @app.get("/api/traffic")
    def api_traffic():
        data = sv.load_traffic(paths.stats)
        return jsonify(sv.traffic(data, time.time(), rng("1h")))

    @app.get("/api/models")
    def api_models():
        return jsonify(sv.model_comparison())

    @app.get("/api/threshold-sweep")
    def api_threshold_sweep():
        return jsonify(sv.threshold_sweep())

    def ml_threshold_state():
        return jsonify({"threshold": mld.load_threshold(mld.threshold_file(paths.alerts)),
                        "default": mld.DEFAULT_PROB_THRESHOLD})

    @app.get("/api/ml-threshold")
    def api_ml_threshold():
        return ml_threshold_state()

    @app.post("/api/ml-threshold")
    def api_set_ml_threshold():
        # Same custom-header guard as 'clear alerts'.
        if request.headers.get("X-IDS-Action") != "set-ml-threshold":
            return jsonify({"error": "forbidden"}), 403
        body = request.get_json(silent=True)
        value = body.get("threshold") if isinstance(body, dict) else None
        if not mld.valid_threshold(value):
            return jsonify({"error": "threshold must be a number between 0 and 1"}), 400
        mld.save_threshold(mld.threshold_file(paths.alerts), value)
        return ml_threshold_state()

    @app.get("/api/tuning")
    def api_tuning():
        return jsonify(sv.tuning(paths))

    @app.get("/export/alerts.csv")
    def export_alerts():
        a = alert_args()
        filtered = sv.filter_alerts(rows(), time.time(), a["range"], a["type"],
                                    a["detector"], a["ip"])
        body = sv.export_csv(sv.sort_alerts(filtered, a["sort"], a["order"]))
        return Response(body, mimetype="text/csv", headers={
            "Content-Disposition": "attachment; filename=alerts_filtered.csv"})

    @app.errorhandler(404)
    def not_found(_):
        return jsonify({"error": "not found"}), 404

    @app.errorhandler(500)
    def server_error(_):
        return jsonify({"error": "internal error"}), 500

    return app


def build_parser() -> argparse.ArgumentParser:
    env = os.environ.get
    d = sv.Paths()
    p = argparse.ArgumentParser(description="IDS dashboard")
    p.add_argument("--alerts-path", default=env("IDS_ALERTS_PATH", d.alerts))
    p.add_argument("--thresholds-path", default=env("IDS_THRESHOLDS_PATH", d.thresholds))
    p.add_argument("--labels-path", default=env("IDS_LABELS_PATH", d.labels))
    p.add_argument("--stats-path", default=env("IDS_STATS_PATH", d.stats))
    p.add_argument("--metrics-path", default=env("IDS_METRICS_PATH", d.metrics))
    p.add_argument("--host", default=env("IDS_DASH_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(env("IDS_DASH_PORT", "5000")))
    p.add_argument("--refresh-seconds", type=float, default=float(env("IDS_DASH_REFRESH", "3")))
    p.add_argument("--demo", action="store_true", help="serve generated sample data")
    return p


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    if a.demo:
        from dashboard.demo_data import make_demo
        paths = make_demo()
        print(f"DEMO mode: sample data in {os.path.dirname(paths.alerts)} (real logs untouched)")
    else:
        paths = sv.Paths(a.alerts_path, a.thresholds_path, a.labels_path, a.metrics_path, a.stats_path)
    app = create_app(paths, demo=a.demo, refresh_seconds=max(1.0, a.refresh_seconds))
    print(f"Dashboard on http://{a.host}:{a.port}")
    app.run(host=a.host, port=a.port, debug=False, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
