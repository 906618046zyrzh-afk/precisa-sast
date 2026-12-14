import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args["host"]
    res = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True)
    return {"stdout": res.stdout}
