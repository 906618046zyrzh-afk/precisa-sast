import flask
from flask import Flask, request

app = Flask(__name__)


@app.route("/home")
def home():
    return flask.render_template("index.html", name=request.args["name"])
