from flask import Flask, Markup, request

app = Flask(__name__)


@app.route("/uid")
def show_uid():
    uid = int(request.args["id"])
    return Markup("<p>uid=%d</p>" % uid)
