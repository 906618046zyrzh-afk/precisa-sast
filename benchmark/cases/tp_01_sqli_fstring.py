import sqlite3
from flask import Flask, request

app = Flask(__name__)
conn = sqlite3.connect("users.db", check_same_thread=False)


@app.route("/user")
def get_user():
    u = request.args["username"]
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, email FROM users WHERE username = '{u}'")
    row = cursor.fetchone()
    return {"user": row}
