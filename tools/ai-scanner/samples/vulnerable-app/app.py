import yaml
from flask import Flask, request, render_template_string

app = Flask(__name__)


@app.route("/greet")
def greet():
    # Server-side template injection: user input rendered as a template.
    return render_template_string("Hello " + request.args.get("name", "world"))


@app.route("/import", methods=["POST"])
def import_config():
    # Unsafe YAML load of untrusted input.
    return {"loaded": str(yaml.load(request.data))}
