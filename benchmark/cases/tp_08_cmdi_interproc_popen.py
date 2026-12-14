import subprocess
from flask import Flask, request

app = Flask(__name__)


def trace_route(target_ip: str) -> str:
    proc = subprocess.Popen(
        f"traceroute {target_ip}",
        shell=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    out, _ = proc.communicate()
    return out


@app.route("/trace")
def trace():
    ip = request.args["ip"]
    return {"output": trace_route(ip)}
