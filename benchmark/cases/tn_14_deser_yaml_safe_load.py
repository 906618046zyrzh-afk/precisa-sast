import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/yaml", methods=["POST"])
def load_yaml():
    cfg = yaml.safe_load(request.data)
    return {"cfg": cfg}
