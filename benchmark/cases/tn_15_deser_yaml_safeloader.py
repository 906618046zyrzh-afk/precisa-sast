import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/yaml_explicit", methods=["POST"])
def load_yaml_explicit():
    cfg = yaml.load(request.data, Loader=yaml.SafeLoader)
    return {"cfg": cfg}
