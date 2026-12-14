import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/item")
def fetch_item():
    item_id = int(request.args["id"])
    resp = requests.get(f"https://internal.example.com/items/{item_id}", timeout=5)
    return resp.text
