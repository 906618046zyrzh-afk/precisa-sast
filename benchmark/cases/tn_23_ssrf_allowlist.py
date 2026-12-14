import requests
from flask import Flask, request

app = Flask(__name__)
ALLOWED_URLS = ("https://a.com/x", "https://b.com/y")


@app.route("/allowed_fetch")
def allowed_fetch():
    u = request.args["u"]
    if u not in ALLOWED_URLS:
        return {"error": "forbidden"}, 403
    return requests.get(u, timeout=5).text
