from flask import Flask, redirect, request, session, url_for
import requests
import base64

app = Flask(__name__)
app.secret_key = "consumer-secret"

OAUTH_PROVIDER_URL = "http://localhost:5000"
CLIENT_ID = "client-id"
CLIENT_SECRET = "client-secret"
REDIRECT_URI = "http://localhost:5001/callback"

@app.route("/")
def index():
    if "access_token" in session:
        return f"""
        <p>Logged in. Access token: {session['access_token']}</p>
        <a href="/profile">Get Profile</a><br>
        <a href="/logout">Logout</a>
        """
    return '<a href="/login">Login with OAuth Provider</a>'

@app.route("/login")
def login():
    auth_url = (
        f"{OAUTH_PROVIDER_URL}/authorize?response_type=code"
        f"&client_id={CLIENT_ID}"
        f"&redirect_uri={REDIRECT_URI}"
        f"&scope=profile"
    )
    return redirect(auth_url)

@app.route("/callback")
def callback():
    code = request.args.get("code")
    if not code:
        return "No code received", 400

    token_url = f"{OAUTH_PROVIDER_URL}/token"
    auth_header = base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()

    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT_URI
    }

    r = requests.post(
        token_url,
        data=data,
        headers={"Authorization": f"Basic {auth_header}"}
    )

    if r.status_code != 200:
        return f"Error fetching token: {r.text}", r.status_code

    token_json = r.json()
    session["access_token"] = token_json["access_token"]
    return redirect(url_for("index"))

@app.route("/profile")
def profile():
    if "access_token" not in session:
        return redirect(url_for("index"))
    r = requests.get(f"{OAUTH_PROVIDER_URL}/me", headers={
        "Authorization": f"Bearer {session['access_token']}"
    })
    print(r.text)
    return r.json()

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

if __name__ == "__main__":
    app.run(port=5001, debug=True)