from flask import Flask

app = Flask(__name__)

# Defines the home route for the Secure Notes application
@app.route("/")
def home():
    return "<h1>Secure Notes</h1><p>Welcome to Secure Notes.</p>"


if __name__ == "__main__":
    # Starts the Flask application with HTTPS using an ad hoc SSL context
    app.run(host="127.0.0.1", port=8000, ssl_context="adhoc")