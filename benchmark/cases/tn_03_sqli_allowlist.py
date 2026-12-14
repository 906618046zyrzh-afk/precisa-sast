import sqlite3
from flask import Flask, request

app = Flask(__name__)
conn = sqlite3.connect("users.db", check_same_thread=False)


@app.route("/users")
def list_users():
    col = request.args["sort"]
    if col not in ("id", "name"):
        return {"error": "invalid sort column"}, 400
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users ORDER BY {col}")
    return {"users": cursor.fetchall()}
