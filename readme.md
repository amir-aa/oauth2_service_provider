# Flask OAuth2 Provider & Consumer

## About 
This application is a sample of implementing central Authentication using OAUTH2 via authlib1.3 library. This Project is available for production environment but first read the Cautions.
- [Flask](https://flask.palletsprojects.com/)
- [Authlib](https://docs.authlib.org/) ≥ 1.3
- [Peewee ORM](http://docs.peewee-orm.com/)
- Bearer-token protected APIs via `@require_oauth`

## WorkFlow
🌐 OAuth2 Flow

    Client App (consumer) redirects to /authorize on the Provider.
    Provider checks if user is logged in:
        If not logged in, redirects to /login.
        After login, shows consent page (authorize.html).
    On consent approval:
        Provider issues authorization code.
    Consumer exchanges code at /token (with code_verifier for PKCE).
    Access token is returned.
    APIs like /me require Authorization: Bearer <access_token>.

## for integrating with flask-login
- Option1: Two methods are available "flask-login OR OAUTH2"
```
from functools import wraps

def require_oauth_or_login(scope):
    def wrapper(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if current_user.is_authenticated:
                return f(*args, **kwargs)
            # If not logged in, try OAuth
            valid, req = require_oauth(scope)(lambda: (True, None))()
            if valid is True:
                return f(*args, **kwargs)
            return login_manager.unauthorized()
        return decorated
    return wrapper
```
- Option2: Only OAUTH2
```
from flask_login import login_user
from authlib.integrations.flask_oauth2 import current_token

@app.before_request
def sync_flask_login_with_oauth():
    if current_token and not current_user.is_authenticated:
        login_user(current_token.user, remember=False)

```

## ⚠️Cautions
For implementing in production consider these items to secure data:
- use SSL/TLS to implement
- use strong app secrets both in Consumer and Provider side
- for each consumer app you have to add a record in DB in oauth2client table, then define strong client_secrets!
- this app does not currently support PKCE for unknown consumers, but you can customize and add it
- use rate limit for your provider using Reverse Proxy or CDN
- protect your consumer apps sessions, unless no provider can save your app and services from attacks

## guide for Development environment
- pip install -r requirements.txt
- python app.py
- python consumer.py
# Author/Developer
This application is written by [Amir Ahmadabadiha](https://linkedin.com/in/amir-ahmadabadiha-259113175) 

the Founder of [Filesaver](https://filesaver.ir/) Platform

Contact Mail | Bug Report:  report@filesaver.ir
## License
This project is licensed under the [GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.html).  