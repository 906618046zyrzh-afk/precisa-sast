import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/config", methods=["POST"])
def load_config():
    cfg = yaml.load(request.data)
    return {"loaded": bool(cfg)}
