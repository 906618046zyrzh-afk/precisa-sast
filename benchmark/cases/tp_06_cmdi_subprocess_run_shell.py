import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/extract", methods=["POST"])
def extract_archive():
    p = request.form["archive"]
    proc = subprocess.run(f"tar xf {p}", shell=True, capture_output=True, text=True)
    return {"stdout": proc.stdout, "returncode": proc.returncode}
