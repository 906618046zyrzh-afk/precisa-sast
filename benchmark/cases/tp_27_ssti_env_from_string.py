import jinja2
from flask import Flask, request

app = Flask(__name__)
env = jinja2.Environment()


@app.route("/banner")
def render_banner():
    title = request.args["title"]
    template = env.from_string(f"<h1>{title}</h1>")
    return template.render()
