import werkzeug.utils
from flask import Flask, request

app = Flask(__name__)


@app.route("/file")
def get_file():
    name = werkzeug.utils.secure_filename(request.args["f"])
    with open("/data/" + name, "r", encoding="utf-8") as fh:
        return fh.read()
