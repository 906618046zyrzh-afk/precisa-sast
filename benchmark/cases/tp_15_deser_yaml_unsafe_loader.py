import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/manifest", methods=["POST"])
def parse_manifest():
    manifest = yaml.load(request.data, Loader=yaml.Loader)
    return {"keys": list(manifest.keys())}
