import urllib.parse
import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/github_user")
def github_user():
    username = urllib.parse.quote(request.args["u"], safe="")
    resp = requests.get("https://api.github.com/users/" + username, timeout=5)
    return resp.text
