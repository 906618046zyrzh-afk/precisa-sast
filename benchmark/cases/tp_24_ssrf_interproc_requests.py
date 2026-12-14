import requests
from flask import Flask, request

app = Flask(__name__)


def fetch_url(u: str) -> str:
    r = requests.get(u, timeout=3)
    return r.text


@app.route("/preview")
def preview():
    target = request.args["u"]
    return fetch_url(target)
