from flask import Flask, request, redirect, url_for, make_response, render_template_string, abort
from werkzeug.security import generate_password_hash, check_password_hash
import secrets, hashlib, time

app = Flask(__name__)

# Pre-seeded user accounts
users = {
    "user1": {
        "password": generate_password_hash("User1Pass!"),
        "role": "user"
    },
    "user2": {
        "password": generate_password_hash("User2Pass!"),
        "role": "user"
    },
    "admin": {
        "password": generate_password_hash("AdminPass!"),
        "role": "admin"
    }
}

# Private notes belonging to each user
notes = {
    "user1": "This is user1's private note.",
    "user2": "This is user2's private note.",
    "admin": "This is the administrator's private note."
}

# Server-side session storage
sessions = {}

# Session inactivity timeout in seconds
SESSION_TIMEOUT = 15 * 60

# Hashes a session token using SHA256 for secure storage
def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()

# Creates a new session for a username and invalidating any previous session
def create_session(username):

    # Invalidates the previous session
    old_token = request.cookies.get("session_id")

    if old_token:
        sessions.pop(hash_token(old_token), None)

    # Generates a new session identifier
    token = secrets.token_hex(32)

    # Stores the session on the server
    sessions[hash_token(token)] = {
        "username": username,
        "last_activity": time.monotonic(),
        "csrf_token": secrets.token_hex(32)
    }

    return token

# Retrieves the current user from the session and updates the last activity timestamp
def get_current_session():
    # Retrieves the session token from the request cookies
    token = request.cookies.get("session_id")

    if not token:
        return None
    
    # Hashes the session token for secure lookup in the server-side session storage
    token_hash = hash_token(token)
    session = sessions.get(token_hash)

    # Retrieves the session from the server-side storage using the hashed token
    if session is None:
        return None

    now = time.monotonic()

    # Checks whether the session has expired
    if now - session["last_activity"] >= SESSION_TIMEOUT:
        sessions.pop(token_hash, None)
        return None

    # Updates the last activity timestamp
    session["last_activity"] = now

    return session

# 
def validate_csrf(session):
    # Validates the CSRF token against the token stored in the session
    submitted_token = request.form.get("csrf_token", "")

    if not secrets.compare_digest(
        submitted_token.encode(),
        session["csrf_token"].encode()
    ):
        abort(403)

# Prevents caching of responses
@app.after_request
def prevent_caching(response):

    response.headers["Cache-Control"] = "no-store"

    return response

# Defines the home route for the Secure Notes application
@app.route("/")
def home():

    session = get_current_session()

    if session is None:
        return redirect(url_for("login"))

    return render_template_string("""
        <h1>Secure Notes</h1>

        <p>Welcome, {{ username }}!</p>
        <p>You have an authenticated session.</p>

        <form action="{{ url_for('logout') }}" method="POST">
            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token }}">

            <button type="submit">Logout</button>
        </form>
    """, username=session["username"],
         csrf_token=session["csrf_token"])

# Defines the login route for the Secure Notes application
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        user = users.get(username)
        # Checks if the user exists and if the provided password is correct
        if user is not None and check_password_hash(
            user["password"], password
        ):
            # Creates a new session for the user
            token = create_session(username)
            # Prepares the response with the new session cookie
            response = make_response(redirect(url_for("home")))
            # Sets the session cookie in the response
            response.set_cookie(
                "session_id",
                token,
                secure=True,
                httponly=True,
                samesite="Strict"
            )

            return response

        return "Invalid username or password.", 401

    return """
        <h1>Secure Notes</h1>
        <h2>Login</h2>

        <form method="POST">
            <label>Username:</label>
            <input type="text" name="username" required>
            <br><br>

            <label>Password:</label>
            <input type="password" name="password" required>
            <br><br>

            <button type="submit">Login</button>
        </form>
    """

# Defines the logout route for the Secure Notes application
@app.route("/logout", methods=["POST"])
def logout():

    session = get_current_session()

    if session is None:
        return redirect(url_for("login"))

    validate_csrf(session)

    # Retrieve the session identifier
    token = request.cookies.get("session_id")

    # Remove the server-side session
    sessions.pop(hash_token(token), None)

    # Redirect the user to the login page
    response = make_response(redirect(url_for("login")))

    # Remove the session cookie from the browser
    response.delete_cookie(
        "session_id",
        secure=True,
        httponly=True,
        samesite="Strict"
    )

    return response

if __name__ == "__main__":
    # Starts the Flask application with HTTPS using an ad hoc SSL context
    app.run(host="127.0.0.1", port=8000, ssl_context="adhoc")