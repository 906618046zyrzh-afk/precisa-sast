import os
import shlex
from flask import Flask, request

app = Flask(__name__)


@app.route("/list")
def list_dir():
    target = shlex.quote(request.args["dir"])
    code = os.system("ls " + target)
    return {"code": code}
