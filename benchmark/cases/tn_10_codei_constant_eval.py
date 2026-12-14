from flask import Flask

app = Flask(__name__)


@app.route("/const")
def const_calc():
    value = eval("1 + 2")
    return {"value": value}
