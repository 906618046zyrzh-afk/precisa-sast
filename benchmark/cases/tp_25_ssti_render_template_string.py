import flask
from flask import Flask, request

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args["name"]
    return flask.render_template_string("Hello " + name)
