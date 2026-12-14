import re
import sqlite3
from flask import Flask, request

app = Flask(__name__)
conn = sqlite3.connect("metrics.db", check_same_thread=False)


@app.route("/count")
def count_rows():
    tbl = request.args["table"]
    if not re.fullmatch(r"[a-z_]+", tbl):
        raise ValueError("Invalid table name")
    cursor = conn.cursor()
    cursor.execute(f"SELECT COUNT(*) FROM {tbl}")
    return {"count": cursor.fetchone()[0]}
