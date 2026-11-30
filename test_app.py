from flask import Flask, request

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST":
        username = request.form.get("username")

        # Intentional XSS vulnerability
        return f"<h3>Hello {username}</h3>"

    return '''
        <h2>Login Page</h2>
        <form method="POST">
            <input name="username" placeholder="Enter username">
            <input type="submit">
        </form>
    '''

app.run(port=5000)