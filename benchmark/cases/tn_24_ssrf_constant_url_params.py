import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/search_api")
def search_api():
    q = request.args["q"]
    resp = requests.get("https://api.example.com/search", params={"q": q}, timeout=5)
    return resp.text
