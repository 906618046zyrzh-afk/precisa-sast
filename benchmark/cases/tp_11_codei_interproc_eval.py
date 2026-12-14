from flask import Flask, request

app = Flask(__name__)


def evaluate_formula(formula: str, context: dict):
    return eval(formula, {"__builtins__": {}}, context)


@app.route("/formula", methods=["POST"])
def apply_formula():
    payload = request.get_json(force=True)
    result = evaluate_formula(payload["formula"], {"x": 10, "y": 5})
    return {"result": result}
