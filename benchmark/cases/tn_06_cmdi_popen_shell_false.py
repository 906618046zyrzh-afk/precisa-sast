import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/search_log")
def search_log():
    q = request.args["q"]
    proc = subprocess.Popen(["grep", q, "log.txt"], shell=False, stdout=subprocess.PIPE, text=True)
    out, _ = proc.communicate()
    return {"matches": out}
