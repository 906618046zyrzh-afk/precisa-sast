import pickle
from flask import Flask, request

app = Flask(__name__)


@app.route("/session/import", methods=["POST"])
def import_session():
    session_obj = pickle.loads(request.data)
    return {"user": session_obj.get("user")}
