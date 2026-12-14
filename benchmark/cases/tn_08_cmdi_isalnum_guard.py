import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/check")
def check_host():
    host = request.args["host"]
    if not host.isalnum():
        return "bad", 400
    code = os.system(f"ping -c 1 {host}")
    return {"code": code}
