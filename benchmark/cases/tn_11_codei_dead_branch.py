from flask import Flask, request

app = Flask(__name__)


@app.route("/disabled")
def disabled_eval():
    x = request.args["x"]
    if False:
        return {"res": eval(x)}
    return {"res": None}
