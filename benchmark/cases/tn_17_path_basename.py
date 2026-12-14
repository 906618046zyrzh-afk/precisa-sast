import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/read")
def read_file():
    name = os.path.basename(request.args["f"])
    with open(os.path.join("/data", name), "r", encoding="utf-8") as fh:
        return fh.read()
