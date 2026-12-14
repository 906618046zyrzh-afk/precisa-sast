import html
from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/escaped")
def escaped_greeting():
    safe_name = html.escape(request.args["name"])
    return render_template_string("Hello " + safe_name)
