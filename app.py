from flask import Flask, jsonify, request, render_template
import os
import database

app = Flask(__name__)

# Ensure database is initialized on startup
database.init_db()

@app.route("/")
def index():
    """Serves the main SOC owner dashboard."""
    return render_template("index.html")

@app.route("/api/stats", methods=["GET"])
def get_stats():
    """Retrieves high-level summary cards stats."""
    try:
        # Check if we should include demo events in stats
        include_demo = request.args.get("include_demo", "false").lower() == "true"
        stats = database.get_stats(include_demo=include_demo)
        return jsonify(stats)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/events", methods=["GET"])
def get_events():
    """Retrieves paginated, filtered, and sorted event logs."""
    try:
        page = int(request.args.get("page", 1))
        limit = int(request.args.get("limit", 10))
        search_ip = request.args.get("search_ip", "").strip()
        date_filter = request.args.get("date", "").strip()
        protocol_filter = request.args.get("protocol", "").strip()
        sort_order = request.args.get("sort", "desc").strip()
        include_demo = request.args.get("include_demo", "false").lower() == "true"
        
        offset = (page - 1) * limit
        
        result = database.get_events(
            limit=limit,
            offset=offset,
            search_ip=search_ip,
            date_filter=date_filter,
            protocol_filter=protocol_filter,
            sort_order=sort_order,
            include_demo=include_demo
        )
        
        return jsonify({
            "events": result["events"],
            "total_count": result["total_count"],
            "page": page,
            "limit": limit
        })
    except ValueError:
        return jsonify({"error": "Invalid pagination parameter"}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/charts", methods=["GET"])
def get_charts():
    """Retrieves aggregated stats specifically formatted for Chart.js charts."""
    try:
        include_demo = request.args.get("include_demo", "false").lower() == "true"
        chart_data = database.get_chart_data(include_demo=include_demo)
        return jsonify(chart_data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/demo/generate", methods=["POST"])
def generate_demo():
    """Generates mock threat intelligence events (marked is_demo = 1)."""
    try:
        database.generate_demo_data()
        return jsonify({"status": "success", "message": "Demo connection events generated."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/demo/clear", methods=["POST"])
def clear_demo():
    """Clears generated mock threat intelligence events (where is_demo = 1)."""
    try:
        database.clear_demo_data()
        return jsonify({"status": "success", "message": "Demo connection events cleared."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    # Bind to localhost by default for safe testing
    app.run(host="127.0.0.1", port=5000, debug=True)
