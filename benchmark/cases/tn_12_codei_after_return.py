from flask import Flask, request

app = Flask(__name__)


@app.route("/noop")
def noop():
    code = request.args["code"]
    return "done"
    exec(code)
