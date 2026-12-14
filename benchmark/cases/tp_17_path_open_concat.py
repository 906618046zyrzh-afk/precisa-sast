from flask import Flask, request

app = Flask(__name__)


@app.route("/report")
def read_report():
    filename = request.args["file"]
    with open("/var/data/" + filename, "r", encoding="utf-8") as fh:
        return fh.read()
