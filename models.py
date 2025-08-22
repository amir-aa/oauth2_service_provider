from peewee import *
from flask_login import UserMixin
import time
db = SqliteDatabase("database.db")
from werkzeug.security import check_password_hash, generate_password_hash
from authlib.integrations.flask_oauth2 import AuthorizationServer, ResourceProtector
from authlib.oauth2.rfc6749 import grants
from authlib.oauth2.rfc6750 import BearerTokenValidator
import time

class BaseModel(Model):
    class Meta:
        database = db


class User(BaseModel, UserMixin):
    id = AutoField()
    username = CharField(unique=True)
    password = CharField()

class OAuth2Client(BaseModel):
    id = AutoField()
    user = ForeignKeyField(User, backref='clients', on_delete='CASCADE')
    client_id = CharField(unique=True, index=True)
    client_secret = CharField()
    client_name = CharField()
    client_uri = CharField(null=True)
    grant_types = CharField(null=True)
    response_types = CharField(null=True)
    scope = CharField(null=True)
    redirect_uris = TextField(null=True)
    token_endpoint_auth_method = CharField(null=True)

    def get_redirect_uris(self):
        return self.redirect_uris.split() if self.redirect_uris else []

    def get_allowed_scope(self, scope):
        if not scope:
            return ''
        allowed = set(self.scope.split()) if self.scope else set()
        request_scopes = set(scope.split())
        return ' '.join(request_scopes & allowed)

    def check_redirect_uri(self, uri):
        return uri in self.get_redirect_uris()

    def check_client_secret(self, client_secret):
        return self.client_secret == client_secret

    def check_response_type(self, response_type):
        if not self.response_types:
            return False
        return response_type in self.response_types.split()

    def check_grant_type(self, grant_type):
        if not self.grant_types:
            return False
        return grant_type in self.grant_types.split()

    def check_token_endpoint_auth_method(self, method):
        return self.token_endpoint_auth_method == method

    def check_endpoint_auth_method(self, method, endpoint):
        # For simplicity, ignore endpoint difference
        return self.token_endpoint_auth_method == method
class OAuth2AuthorizationCode(BaseModel):
    id = AutoField()
    code = CharField(index=True)
    client_id = CharField(index=True)
    redirect_uri = CharField(null=True)
    response_type = CharField(null=True)
    scope = CharField(null=True)
    auth_time = IntegerField()
    nonce = CharField(null=True)
    user = ForeignKeyField(User, backref='codes', on_delete='CASCADE')
    def get_redirect_uri(self):
        return self.redirect_uri
    def get_scope(self):
        return self.scope

class OAuth2Token(BaseModel):
    id = AutoField()
    client_id = CharField(index=True)
    token_type = CharField()
    access_token = CharField(unique=True)
    refresh_token = CharField(null=True, unique=True)
    scope = CharField(null=True)
    revoked = BooleanField(default=False)
    issued_at = IntegerField(default=time.time())
    expires_in = IntegerField(default=time.time()+3600)
    refresh_token_expires_at = IntegerField(null=True)
    user = ForeignKeyField(User, backref='tokens', on_delete='CASCADE')
    
    
    def is_expired(self):
        return self.issued_at +self.expires_in < time.time()
    def is_revoked(self):
        return self.revoked
    def is_refresh_token_expired(self):
        return self.revoked or (self.refresh_token_expires_at and self.refresh_token_expires_at < time.time())
    def get_scope(self):
        return self.scope

def init_db():
    db.connect()
    db.create_tables([User, OAuth2Client, OAuth2AuthorizationCode, OAuth2Token])


# ================= OAUTH2 SETUP =================
def query_client(client_id):
    return OAuth2Client.get_or_none(OAuth2Client.client_id == client_id)


class PasswordGrant(grants.ResourceOwnerPasswordCredentialsGrant):
    def authenticate_user(self, username, password):
        user = User.get_or_none(User.username == username)
        if user and check_password_hash(user.password, password):
            return user

class AuthorizationCodeGrant(grants.AuthorizationCodeGrant):
    def save_authorization_code(self, code, request):
        # Here 'code' is a string in Authlib 1.x
        OAuth2AuthorizationCode.create(
            code=code,  # ✅ Store it directly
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
def save_token(token_data, request):
    OAuth2Token.delete().where(
        (OAuth2Token.client_id == request.client.client_id) &
        (OAuth2Token.user == request.user)
    ).execute()
    OAuth2Token.create(
        client_id=request.client.client_id,
        user=request.user,
        **token_data
    )


# ================= RESOURCE PROTECTION =================
class MyBearerTokenValidator(BearerTokenValidator):
    def authenticate_token(self, token_string):
        return OAuth2Token.get_or_none(OAuth2Token.access_token == token_string)

    def request_invalid(self, request):
        return False

    def token_revoked(self, token):
        return token.revoked


require_oauth = ResourceProtector()
require_oauth.register_token_validator(MyBearerTokenValidator())

