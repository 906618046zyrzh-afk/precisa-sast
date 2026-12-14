import base64
import dill
from flask import Flask, request

app = Flask(__name__)


@app.route("/restore", methods=["POST"])
def restore_state():
    raw = base64.b64decode(request.form["b"])
    state = dill.loads(raw)
    return {"state": str(state)}
