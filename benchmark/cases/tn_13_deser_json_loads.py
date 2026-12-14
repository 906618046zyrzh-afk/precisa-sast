import json
from flask import Flask, request

app = Flask(__name__)


@app.route("/data", methods=["POST"])
def load_json():
    obj = json.loads(request.data)
    return {"ok": True, "keys": list(obj.keys())}
