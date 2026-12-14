import os
import flask
from flask import Flask, request

app = Flask(__name__)
UPLOAD_DIR = "/var/uploads"


@app.route("/download")
def download_file():
    p = request.args["p"]
    return flask.send_file(os.path.join(UPLOAD_DIR, p))
