from flask import Blueprint, jsonify, request, render_template, abort, Response
from .engine import run_scan, SCANS, ScanConfigurationError, html_report, csv_report

bp = Blueprint("main", __name__)

@bp.get("/")
def index():
    return render_template("index.html")

@bp.get("/health")
def health():
    return jsonify({"status": "healthy"})

@bp.post("/api/scans")
def create_scan():
    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"error": "Request body must be valid JSON."}), 400
    try:
        scan = run_scan(payload)
        return jsonify(scan), 201
    except ScanConfigurationError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        # Do not disclose credentials, tokens, stack traces or internal exception data.
        return jsonify({"error": "Scan could not be started due to an internal error."}), 500

@bp.get("/api/scans/<scan_id>")
def get_scan(scan_id):
    scan = SCANS.get(scan_id)
    if not scan:
        abort(404)
    return jsonify(scan)

@bp.get("/reports/<scan_id>.html")
def get_html_report(scan_id):
    scan = SCANS.get(scan_id)
    if not scan:
        abort(404)
    return Response(html_report(scan), mimetype="text/html")

@bp.get("/reports/<scan_id>.csv")
def get_csv_report(scan_id):
    scan = SCANS.get(scan_id)
    if not scan:
        abort(404)
    return Response(
        csv_report(scan), mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.csv"'}
    )
