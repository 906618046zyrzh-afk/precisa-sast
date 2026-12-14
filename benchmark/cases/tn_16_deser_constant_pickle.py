import pickle
from flask import Flask

app = Flask(__name__)


@app.route("/default_pickle")
def default_pickle():
    val = pickle.loads(b"\x80\x04N.")
    return {"val": val}
