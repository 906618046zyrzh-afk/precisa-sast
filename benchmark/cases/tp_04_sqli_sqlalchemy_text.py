from fastapi import FastAPI, Request
from sqlalchemy import create_engine, text

app = FastAPI()
engine = create_engine("sqlite:///orders.db")


@app.get("/orders")
def get_orders(req: Request):
    status = req.query_params["status"]
    with engine.connect() as conn:
        result = conn.execute(text(f"SELECT id, total FROM orders WHERE status = '{status}'"))
        return {"orders": [row[0] for row in result]}
