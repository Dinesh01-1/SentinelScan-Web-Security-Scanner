from flask import Flask, make_response, render_template

app = Flask(__name__)

@app.route("/")
def index():
    response = make_response(render_template("index.html"))
    response.set_cookie("session", "demo-session")
    response.headers["Server"] = "DemoServer/1.0"
    response.headers["X-Powered-By"] = "Flask-Demo"
    response.headers["Access-Control-Allow-Origin"] = "*"
    return response

@app.route("/login", methods=["GET", "POST"])
def login():
    response = make_response(render_template("login.html"))
    response.set_cookie("auth", "demo-auth")
    return response

@app.route("/debug")
def debug():
    return "<html><body><h1>Debug page</h1><p>traceback and debug=true are visible in this demo.</p></body></html>"

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
