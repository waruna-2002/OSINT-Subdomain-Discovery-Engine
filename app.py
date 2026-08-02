from flask import Flask, render_template, request, jsonify
from modules.osint import run_full_recon
import time

app = Flask(__name__)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.json
    domain = data.get("domain", "").strip().lower()
    threads = int(data.get("threads", 15))

    if not domain:
        return jsonify({"error": "Target Domain is required!"}), 400

    start_time = time.time()
    recon_data = run_full_recon(domain, threads=threads)
    elapsed = round(time.time() - start_time, 2)

    live_count = sum(1 for r in recon_data["results"] if r["is_live"])

    return jsonify({
        "status": "success",
        "domain": domain,
        "elapsed_seconds": elapsed,
        "total_found": recon_data["total_passive_found"],
        "live_count": live_count,
        "results": recon_data["results"]
    })

if __name__ == "__main__":
    print("🚀 OSINT Subdomain Dashboard running at http://127.0.0.1:5000")
    app.run(debug=True, port=5000)