import shutil
from flask import Flask, request

app = Flask(__name__)


@app.route("/cleanup", methods=["POST"])
def cleanup_dir():
    subdir = request.form["dir"]
    shutil.rmtree("/tmp/work/" + subdir)
    return {"deleted": True}
