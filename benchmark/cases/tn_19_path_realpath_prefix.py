import os
from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/safe_open")
def safe_open():
    p = os.path.realpath(os.path.join("/data", request.args["f"]))
    if not p.startswith("/data/"):
        abort(403)
    with open(p, "r", encoding="utf-8") as fh:
        return fh.read()
