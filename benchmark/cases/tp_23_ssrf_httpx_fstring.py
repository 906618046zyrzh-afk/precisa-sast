import httpx
from flask import Flask, request

app = Flask(__name__)


@app.route("/notify", methods=["POST"])
def notify_host():
    host = request.args["host"]
    resp = httpx.post(f"http://{host}/api", json={"status": "ready"})
    return {"code": resp.status_code}
