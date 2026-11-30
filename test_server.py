"""
test_server.py
--------------
A deliberately vulnerable local server for safe testing.
Run this in one terminal, then scan it with cli.py in another.

Usage:
  python3 test_server.py
  # Then in another terminal:
  python3 cli.py http://localhost:5556
"""

from flask import Flask, request

app = Flask(__name__)

@app.route("/")
def index():
    return """
    <html><body>
    <h1>Test Vulnerable App</h1>
    <p>This app is intentionally vulnerable for testing purposes.</p>
    <a href="/login">Login Page</a> | <a href="/search">Search Page</a>
    </body></html>
    """

@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # Simulates SQL injection vulnerability — leaks DB error
        if "'" in username or '"' in username or "--" in username:
            msg = (f"Warning: mysql_fetch_array() expects parameter 1, "
                   f"mysql_query() error in your SQL syntax near '{username}'. "
                   f"Query failed on line 42.")
        elif username == "admin" and password == "admin":
            msg = "Welcome back, admin!"
        else:
            msg = "Login failed. Invalid credentials."
    return f"""
    <html><body>
    <h2>Login</h2>
    <form action="/login" method="POST">
      <label>Username: <input name="username" type="text" placeholder="admin"></label><br><br>
      <label>Password: <input name="password" type="password" placeholder="password"></label><br><br>
      <input type="submit" value="Login">
    </form>
    <p style="color:red">{msg}</p>
    </body></html>
    """

@app.route("/search")
def search():
    q = request.args.get("q", "")
    # Reflects input directly into HTML — vulnerable to XSS
    return f"""
    <html><body>
    <h2>Search</h2>
    <form action="/search" method="GET">
      <input name="q" type="text" placeholder="Search anything...">
      <input type="submit" value="Search">
    </form>
    <p>You searched for: {q}</p>
    </body></html>
    """

@app.route("/about")
def about():
    return "<html><body><h2>About</h2><p>Test app v1.0</p><a href='/'>Home</a></body></html>"

if __name__ == "__main__":
    print("=" * 50)
    print("  Vulnerable Test Server")
    print("  http://localhost:5556")
    print("  Press Ctrl+C to stop")
    print("=" * 50)
    app.run(host="127.0.0.1", port=5556, debug=False)
