import pathlib
from fastapi import FastAPI, Request

app = FastAPI()


@app.get("/read")
def read_doc(request: Request):
    f = request.query_params["f"]
    text = pathlib.Path(f).read_text(encoding="utf-8")
    return {"text": text}
