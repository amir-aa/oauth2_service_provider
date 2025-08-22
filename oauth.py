from authlib.integrations.flask_oauth2 import AuthorizationServer
from authlib.oauth2.rfc6749 import grants
from werkzeug.security import check_password_hash
from models import OAuth2Client, OAuth2AuthorizationCode, OAuth2Token, User
import time

# =======================
# Client query function
# =======================
def query_client(client_id):
    return OAuth2Client.get_or_none(OAuth2Client.client_id == client_id)


# =======================
# Password Grant Example
# =======================
class PasswordGrant(grants.ResourceOwnerPasswordCredentialsGrant):
    def authenticate_user(self, username, password):
        user = User.get_or_none(User.username == username)
        if user and check_password_hash(user.password, password):
            return user
        return None


# =======================
# Authorization Code Grant
# =======================
class AuthorizationCodeGrant(grants.AuthorizationCodeGrant):
    def save_authorization_code(self, code, request):
        OAuth2AuthorizationCode.create(
            code=code['code'],
            client_id=request.client.client_id,
            redirect_uri=request.redirect_uri,
            response_type=request.response_type,
            scope=request.scope,
            auth_time=int(time.time()),
            nonce=getattr(request, 'nonce', None),
            user=request.user
        )
        return code

    def query_authorization_code(self, code, client):
        return OAuth2AuthorizationCode.get_or_none(
            (OAuth2AuthorizationCode.code == code) &
            (OAuth2AuthorizationCode.client_id == client.client_id)
        )

    def delete_authorization_code(self, authorization_code):
        authorization_code.delete_instance()

    def authenticate_user(self, authorization_code):
        return authorization_code.user


# =======================
# Token Storage
# =======================
def save_token(token_data, request):
    # Remove old tokens for the same user/client
    OAuth2Token.delete().where(
        (OAuth2Token.client_id == request.client.client_id) &
        (OAuth2Token.user == request.user)
    ).execute()

    # Store the new token
    OAuth2Token.create(
        client_id=request.client.client_id,
        user=request.user,
        **token_data
    )


# =======================
# OAuth2 Server Configuration
# =======================
def config_oauth(app):
    server = AuthorizationServer(app, query_client=query_client, save_token=save_token)
    server.register_grant(AuthorizationCodeGrant)
    server.register_grant(PasswordGrant)  # Optional password grant
    return server