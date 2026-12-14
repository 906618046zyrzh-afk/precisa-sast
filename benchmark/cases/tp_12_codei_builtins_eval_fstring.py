import builtins
from flask import Flask, request

app = Flask(__name__)


@app.route("/offset")
def compute_offset():
    offset = request.args["offset"]
    result = builtins.eval(f"100 + {offset}")
    return {"result": result}
