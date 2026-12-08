# app.py
from datetime import datetime
from flask import Flask, render_template, jsonify, abort
from scanner.docker_scanner import (
    get_all_containers, get_container_by_name,
    get_dashboard_summary, get_recommendations
)

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Page routes
# ---------------------------------------------------------------------------

@app.route("/")
def dashboard():
    from scanner.data_provider import DATA_MODE, LiveConnectionError
    from scanner.scan_history import get_last_assessment_time
    try:
        containers = get_all_containers()
    except LiveConnectionError as e:
        import os
        cfg = {"host": os.environ.get("KALI_SSH_HOST","127.0.0.1"),
               "port": os.environ.get("KALI_SSH_PORT","2222"),
               "user": os.environ.get("KALI_SSH_USER","selvapriya")}
        return render_template("live_error.html", error=str(e), mode=DATA_MODE, config=cfg), 503
    summary   = get_dashboard_summary(containers)
    recs      = get_recommendations(containers)
    last_time = get_last_assessment_time() or datetime.now().strftime("%d %b %Y, %I:%M %p")
    return render_template("dashboard.html",
                           summary=summary,
                           containers=containers,
                           recommendations=recs,
                           last_assessment=last_time,
                           mode=DATA_MODE)


@app.route("/containers")
def containers_page():
    from scanner.data_provider import DATA_MODE, LiveConnectionError
    try:
        containers = get_all_containers()
    except LiveConnectionError as e:
        import os
        cfg = {"host": os.environ.get("KALI_SSH_HOST","127.0.0.1"),
               "port": os.environ.get("KALI_SSH_PORT","2222"),
               "user": os.environ.get("KALI_SSH_USER","selvapriya")}
        return render_template("live_error.html", error=str(e), mode=DATA_MODE, config=cfg), 503
    return render_template("containers.html", containers=containers)


@app.route("/containers/<container_name>")
def container_detail(container_name):
    container = get_container_by_name(container_name)
    if container is None:
        abort(404)
    return render_template("container_detail.html", c=container)


@app.route("/connection-test")
def connection_test():
    import os
    from scanner.data_provider import get_connection_status, DATA_MODE
    status = get_connection_status()
    cfg = {"host": os.environ.get("KALI_SSH_HOST", "127.0.0.1"),
           "port": os.environ.get("KALI_SSH_PORT", "2222"),
           "user": os.environ.get("KALI_SSH_USER", "selvapriya")}
    return render_template("connection_test.html", status=status, mode=DATA_MODE, config=cfg)


@app.route("/vuln-scan")
def vuln_scan():
    from scanner.data_provider import DATA_MODE, LiveConnectionError
    try:
        containers = get_all_containers()
    except LiveConnectionError as e:
        import os
        cfg = {"host": os.environ.get("KALI_SSH_HOST","127.0.0.1"),
               "port": os.environ.get("KALI_SSH_PORT","2222"),
               "user": os.environ.get("KALI_SSH_USER","selvapriya")}
        return render_template("live_error.html", error=str(e), mode=DATA_MODE, config=cfg), 503
    return render_template("vuln_scan.html", containers=containers, mode=DATA_MODE)


@app.route("/security-checks")
def security_checks():
    from scanner.data_provider import DATA_MODE, LiveConnectionError
    try:
        containers = get_all_containers()
    except LiveConnectionError as e:
        import os
        cfg = {"host": os.environ.get("KALI_SSH_HOST","127.0.0.1"),
               "port": os.environ.get("KALI_SSH_PORT","2222"),
               "user": os.environ.get("KALI_SSH_USER","selvapriya")}
        return render_template("live_error.html", error=str(e), mode=DATA_MODE, config=cfg), 503
    return render_template("security_checks.html", containers=containers, mode=DATA_MODE)


@app.route("/reports")
def reports():
    from scanner.data_provider import DATA_MODE, LiveConnectionError
    from scanner.scan_history import get_history
    try:
        containers = get_all_containers()
    except LiveConnectionError as e:
        import os
        cfg = {"host": os.environ.get("KALI_SSH_HOST","127.0.0.1"),
               "port": os.environ.get("KALI_SSH_PORT","2222"),
               "user": os.environ.get("KALI_SSH_USER","selvapriya")}
        return render_template("live_error.html", error=str(e), mode=DATA_MODE, config=cfg), 503
    summary = get_dashboard_summary(containers)
    history = get_history()
    return render_template("reports.html", containers=containers,
                           summary=summary, history=history, mode=DATA_MODE,
                           generated=datetime.now().strftime("%d %b %Y, %I:%M %p"))


@app.route("/about")
def about():
    from scanner.data_provider import DATA_MODE
    return render_template("about.html", mode=DATA_MODE)


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------

@app.route("/api/dashboard/summary")
def api_dashboard_summary():
    containers = get_all_containers()
    return jsonify(get_dashboard_summary(containers))


@app.route("/api/containers")
def api_containers():
    from scanner.data_provider import LiveConnectionError
    try:
        containers = get_all_containers()
    except LiveConnectionError as e:
        return jsonify({"error": "live_connection_failed", "message": str(e)}), 503
    slim = [{k: v for k, v in c.items() if k != "findings"} for c in containers]
    return jsonify(slim)


@app.route("/api/containers/<container_name>")
def api_container_detail(container_name):
    container = get_container_by_name(container_name)
    if container is None:
        abort(404)
    return jsonify(container)


@app.route("/api/containers/<container_name>/scan", methods=["POST"])
def api_scan_container(container_name):
    from scanner.scan_history import add_record
    container = get_container_by_name(container_name)
    if container is None:
        return jsonify({"error": "Container not found"}), 404
    add_record(container["name"], container["score"],
               container["risk_level"], container["findings"])
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return jsonify({
        "status":     "completed",
        "scan_type":  "Security Assessment",
        "scan_time":  scan_time,
        "container":  container["name"],
        "score":      container["score"],
        "risk_level": container["risk_level"],
        "findings":   container["findings"],
        "message":    "Assessment completed.",
    })


@app.route("/api/scan-all", methods=["POST"])
def api_scan_all():
    from scanner.scan_history import add_record
    from scanner.data_provider import LiveConnectionError
    try:
        containers = get_all_containers()
    except LiveConnectionError as e:
        return jsonify({"error": "live_connection_failed", "message": str(e)}), 503
    results = []
    for c in containers:
        add_record(c["name"], c["score"], c["risk_level"], c["findings"])
        results.append({"container": c["name"], "score": c["score"], "risk_level": c["risk_level"]})
    return jsonify({"status": "completed", "scanned": len(results), "results": results})


@app.route("/api/connection-status")
def api_connection_status():
    from scanner.data_provider import get_connection_status
    return jsonify(get_connection_status())


@app.route("/api/scan-history")
def api_scan_history():
    from scanner.scan_history import get_history
    return jsonify(get_history())


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Not found"}), 404


@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Internal server error"}), 500


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    from scanner.data_provider import DATA_MODE
    print("=" * 55)
    print("  Docker Container Security Assessment")
    print(f"  Mode: {DATA_MODE.upper()}")
    print("  Open: http://127.0.0.1:5000")
    print("=" * 55)
    app.run(debug=True, host="127.0.0.1", port=5000)
