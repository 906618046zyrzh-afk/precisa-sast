import sqlite3
from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect("accounts.db", check_same_thread=False)


def build_role_query(role_name: str) -> str:
    return "SELECT id, name FROM accounts WHERE role = '{}'".format(role_name)


@app.route("/accounts")
def list_accounts():
    role = request.args["role"]
    query = build_role_query(role)
    cursor = db.cursor()
    cursor.execute(query)
    return {"accounts": cursor.fetchall()}
