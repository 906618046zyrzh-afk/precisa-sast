import ast
from flask import Flask, request

app = Flask(__name__)


@app.route("/parse")
def parse_data():
    parsed = ast.literal_eval(request.args["data"])
    return {"parsed": parsed}
