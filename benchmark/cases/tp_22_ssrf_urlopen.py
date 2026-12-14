import urllib.request
from flask import Flask, request

app = Flask(__name__)


@app.route("/fetch", methods=["POST"])
def fetch_target():
    target = request.form["target"]
    with urllib.request.urlopen(target, timeout=5) as resp:
        return resp.read().decode("utf-8")
