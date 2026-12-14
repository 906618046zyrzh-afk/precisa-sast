import jinja2
from flask import Flask, request

app = Flask(__name__)


@app.route("/welcome")
def welcome():
    return jinja2.Template("Hello {{ x }}").render(x=request.args["x"])
