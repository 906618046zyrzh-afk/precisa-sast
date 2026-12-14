import html
from flask import Flask, Markup, request

app = Flask(__name__)


@app.route("/safe_div")
def safe_div():
    q = html.escape(request.args["q"])
    return Markup("<div>" + q + "</div>")
