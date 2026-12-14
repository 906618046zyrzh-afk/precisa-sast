import flask
from flask import Flask, request

app = Flask(__name__)


@app.route("/search")
def search():
    q = request.args["q"]
    return flask.Markup(f"<div>{q}</div>")
