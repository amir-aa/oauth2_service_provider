from flask import Flask, render_template, request, redirect, url_for
from flask_login import LoginManager, login_user, logout_user, login_required, current_user, UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from peewee import *
from authlib.integrations.flask_oauth2 import AuthorizationServer, ResourceProtector
from authlib.oauth2.rfc6749 import grants
from authlib.oauth2.rfc6750 import BearerTokenValidator
import time

from models import *
# ================= FLASK APP =================
app = Flask(__name__)
app.secret_key = "provider-secret"

login_manager = LoginManager(app)


@login_manager.user_loader
def load_user(user_id):
    return User.get_or_none(User.id == int(user_id))


init_db()

# Create default user/client if not exists
from werkzeug.security import gen_salt

if not User.select().exists():
    user = User.create(username="admin", password=generate_password_hash("123"))
    OAuth2Client.create(
        user=user,
        client_id="client-id",
        client_secret="client-secret",
        client_name="Demo App",
        redirect_uris="http://localhost:5001/callback",
        scope="profile",
        grant_types="authorization_code",
        response_types="code",
        token_endpoint_auth_method="client_secret_basic"
    )

server = AuthorizationServer(app, query_client=query_client, save_token=save_token)
server.register_grant(AuthorizationCodeGrant)
server.register_grant(PasswordGrant)


@app.route("/")
def index():
    return "OAuth2 Provider Running"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = User.get_or_none(User.username == request.form['username'])
        if user and check_password_hash(user.password, request.form['password']):
            login_user(user)
            return redirect(request.args.get('next') or url_for('index'))
        return "Invalid credentials"
    return render_template("login.html")
@app.errorhandler(401)
def handle_unauthorized(e):
    return redirect(url_for("login", next=request.url))

@app.route("/logout")
def logout():
    logout_user()
    return redirect(url_for('index'))

#from authlib.integrations.flask_oauth2 import OAuth2Request

@app.route("/authorize", methods=["GET", "POST"])
@login_required
def authorize():
    if request.method == "GET":
        try:
            grant = server.get_consent_grant(end_user=current_user)
        except Exception as e:
            return str(e)
        return render_template("authorize.html", user=current_user, grant=grant)

    confirmed = request.form.get("confirm", "no")

    #  Wrap Flask request properly for Authlib
    oauth2_request = server.create_oauth2_request(request)
    grant = server.get_authorization_grant(oauth2_request)

    return server.create_authorization_response(
        grant_user=current_user if confirmed == "yes" else None,
        grant=grant
    )

@app.route("/token", methods=["POST"])
def issue_token():
    return server.create_token_response()

from authlib.integrations.flask_oauth2 import current_token
@app.route("/me")
@require_oauth("profile")
def me():
    user = current_token.user
    #print(user.__dict__)
    return {"id": user.id, "username": user.username}

# ================= HTML Templates =================
@app.context_processor
def inject_templates():
    return {}







if __name__ == "__main__":
    app.run(port=5000, debug=True)