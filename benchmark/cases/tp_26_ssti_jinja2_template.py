import jinja2
from flask import Flask, request

app = Flask(__name__)


@app.route("/preview_tpl", methods=["POST"])
def preview_tpl():
    tpl = request.form["tpl"]
    return jinja2.Template(tpl).render(user="guest")
