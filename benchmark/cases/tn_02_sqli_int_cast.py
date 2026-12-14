import sqlite3
from flask import Flask, request

app = Flask(__name__)
conn = sqlite3.connect("users.db", check_same_thread=False)


@app.route("/user_by_id")
def get_user_by_id():
    uid = int(request.args["id"])
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
    return {"user": cursor.fetchone()}
