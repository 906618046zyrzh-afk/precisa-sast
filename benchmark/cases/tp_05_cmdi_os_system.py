import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping_host():
    host = request.args["host"]
    code = os.system("ping -c 1 " + host)
    return {"exit_code": code}
