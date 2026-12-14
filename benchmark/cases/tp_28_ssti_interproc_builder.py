from flask import Flask, render_template_string, request

app = Flask(__name__)


def build_email_template(subject: str) -> str:
    return f"<div class='mail'><h2>{subject}</h2><p>Welcome!</p></div>"


@app.route("/mail")
def mail_preview():
    subj = request.args["subject"]
    tpl = build_email_template(subj)
    return render_template_string(tpl)
