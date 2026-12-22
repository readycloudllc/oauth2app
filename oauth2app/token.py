# -*- coding: utf-8 -*-


"""OAuth 2.0 Token Generation"""
from six import text_type

try:
    import simplejson as json
except ImportError:
    import json
import re
from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from hmac import compare_digest
from urllib.parse import unquote_plus, urlsplit
from django.http import HttpResponse
from django.contrib.auth import authenticate
from django.views.decorators.csrf import csrf_exempt
from .exceptions import OAuth2Exception
from .consts import ACCESS_TOKEN_EXPIRATION, REFRESH_TOKEN_LENGTH
from .consts import AUTHENTICATION_METHOD, MAC, BEARER, MAC_KEY_LENGTH
from .consts import REFRESHABLE
from .lib.uri import normalize
from .models import Client, AccessRange, Code, AccessToken, TimestampGenerator
from .models import KeyGenerator


absolute_http_url_re = re.compile(r"^https?://", re.I)


class AccessTokenException(OAuth2Exception):
    """Access Token exception base class."""
    pass


class UnvalidatedRequest(OAuth2Exception):
    """The method requested requires a validated request to continue."""
    pass


class InvalidRequest(AccessTokenException):
    """The request is missing a required parameter, includes an
    unsupported parameter or parameter value, repeats a
    parameter, includes multiple credentials, utilizes more
    than one mechanism for authenticating the client, or is
    otherwise malformed."""
    error = 'invalid_request'


class InvalidClient(AccessTokenException):
    """Client authentication failed (e.g. unknown client, no
    client credentials included, multiple client credentials
    included, or unsupported credentials type)."""
    error = 'invalid_client'


class UnauthorizedClient(AccessTokenException):
    """The client is not authorized to request an authorization
    code using this method."""
    error = 'unauthorized_client'


class InvalidGrant(AccessTokenException):
    """The provided authorization grant is invalid, expired,
    revoked, does not match the redirection URI used in the
    authorization request, or was issued to another client."""
    error = 'invalid_grant'


class UnsupportedGrantType(AccessTokenException):
    """The authorization grant type is not supported by the
    authorization server."""
    error = 'unsupported_grant_type'


class InvalidScope(AccessTokenException):
    """The requested scope is invalid, unknown, malformed, or
    exceeds the scope granted by the resource owner."""
    error = 'invalid_scope'


@csrf_exempt
def handler(request, data=None, code_key=None):
    """Token access handler. Conveneince function that wraps the Handler()
    callable.

    **Args:**

    * *request:* Django HttpRequest object.
    """
    if code_key:
        return TokenGenerator()(request, data, code_key)
    else:
        return TokenGenerator()(request)


class TokenGenerator(object):
    """Token access handler. Validates authorization codes, refresh tokens,
    username/password pairs, and generates a JSON formatted authorization code.

    **Args:**

    * *request:* Django HttpRequest object.

    **Kwargs:**

    * *scope:* An iterable of oauth2app.models.AccessRange objects representing
      the scope the token generator will grant. *Default None*
    * *authentication_method:* Type of token to generate. Possible
      values are: oauth2app.consts.MAC and oauth2app.consts.BEARER
      *Default oauth2app.consts.BEARER*
    * *refreshable:* Boolean value indicating whether issued tokens are
      refreshable. *Default True*
    """

    valid = False
    code = None
    code_key = None
    client = None
    access_token = None
    user = None
    error = None
    request = None

    def __init__(
            self,
            scope=None,
            authentication_method=AUTHENTICATION_METHOD,
            refreshable=REFRESHABLE):
        self.refreshable = refreshable
        if authentication_method not in [BEARER, MAC]:
            raise OAuth2Exception("Possible values for authentication_method are oauth2app.consts.MAC and oauth2app.consts.BEARER")
        self.authentication_method = authentication_method
        if scope is None:
            self.authorized_scope = None
        elif isinstance(scope, AccessRange):
            self.authorized_scope = set([scope.key])
        else:
            self.authorized_scope = set([x.key for x in scope])

    @csrf_exempt
    def __call__(self, request, data=None, code_key=None):
        """Django view that handles the token endpoint. Returns a JSON formatted
        authorization code.

        **Args:**

        * *request:* Django HttpRequest object.

        """
        if request.method != 'POST':
            self.request = request
            self.callback = None
            self.error = InvalidRequest('Token requests must use POST.')
            return self.error_response()

        if data is not None:
            self.grant_type = data.get('grant_type')
            self.client_id = data.get('client_id')
            self.client_secret = data.get('client_secret')
            self.scope = data.get('scope')

            # authorization_code, see 4.1.3.  Access Token Request
            if code_key:
                self.code_key = code_key
            else:
                self.code_key = data.get('code')
            self.redirect_uri = data.get('redirect_uri')
            # refresh_token, see 6.  Refreshing an Access Token
            self.refresh_token = data.get('refresh_token')
            # password, see 4.3.2. Access Token Request
            self.email = data.get('email')
            self.username = data.get('username')
            self.password = data.get('password')
            # Optional json callback
            self.callback = data.get('callback')
        else:
            self.grant_type = request.POST.get('grant_type')
            self.client_id = request.POST.get('client_id')
            self.client_secret = request.POST.get('client_secret')
            self.scope = request.POST.get('scope')

            # authorization_code, see 4.1.3.  Access Token Request
            if code_key:
                self.code_key = code_key
            else:
                self.code_key = request.POST.get('code')
            self.redirect_uri = request.POST.get('redirect_uri')
            # refresh_token, see 6.  Refreshing an Access Token
            self.refresh_token = request.POST.get('refresh_token')
            # password, see 4.3.2. Access Token Request
            self.email = request.POST.get('email')
            self.username = request.POST.get('username')
            self.password = request.POST.get('password')
            # Optional json callback
            self.callback = request.POST.get('callback')

        if self.scope is not None:
            self.scope = set(self.scope.split())
        self.request = request
        try:
            self.validate()
        except AccessTokenException:
            return self.error_response()
        return self.grant_response()

    def validate(self):
        """Validate the request. Raises an AccessTokenException if the
        request fails authorization.

        *Returns None*"""
        try:
            self._validate()
        except AccessTokenException as e:
            self.error = e
            raise e
        self.valid = True

    def _validate(self):
        """Validate the request."""
        # Check response type
        if self.grant_type is None:
            raise InvalidRequest('No grant_type provided.')
        if self.grant_type not in [
                "authorization_code",
                "refresh_token",
                "client_credentials"]:
            raise UnsupportedGrantType('No grant type: %s' % self.grant_type)
        authorization = self.request.META.get('HTTP_AUTHORIZATION')
        if authorization is not None:
            parts = authorization.split()
            if len(parts) != 2 or parts[0].lower() != 'basic':
                raise InvalidClient('Client authentication failed.')
            try:
                decoded = b64decode(parts[1], validate=True).decode('utf-8')
            except (Base64Error, ValueError, UnicodeError):
                raise InvalidClient('Client authentication failed.')
            key, separator, secret = decoded.partition(':')
            if not separator or not key:
                raise InvalidClient('Client authentication failed.')
            try:
                key = unquote_plus(key, encoding='utf-8', errors='strict')
                secret = unquote_plus(secret, encoding='utf-8', errors='strict')
            except (UnicodeError, ValueError):
                raise InvalidClient('Client authentication failed.')
            if self.client_id is not None and self.client_id != key:
                raise InvalidRequest('Multiple client authentication mechanisms provided.')
            if self.client_secret is not None:
                raise InvalidRequest('Multiple client authentication mechanisms provided.')
            self.client_id = key
            self._basic_secret = secret
        if self.client_id is None:
            raise InvalidClient('Client authentication failed.')
        try:
            self.client = Client.objects.get(key=self.client_id)
        except Client.DoesNotExist:
            raise InvalidClient('Client authentication failed.')

        if not self.client.approved:
            raise InvalidClient('Client authentication failed.')
        self._validate_access_credentials()

        # Only authorization code exchanges require a redirect URI.
        if self.grant_type == 'authorization_code':
            if self.redirect_uri is None:
                uris = self.client.redirect_uris
                if not isinstance(uris, list) or not uris:
                    raise InvalidRequest('No redirect_uri provided or registered.')
                self.redirect_uri = uris[0]
            if not self._is_valid_redirect_uri(self.redirect_uri):
                raise InvalidRequest('Invalid redirect_uri.')
        # Scope
        if self.scope is not None:
            access_ranges = AccessRange.objects.filter(key__in=self.scope)
            access_ranges = set(access_ranges.values_list('key', flat=True))
            difference = access_ranges.symmetric_difference(self.scope)
            if len(difference) != 0:
                raise InvalidScope("Following access ranges doesn't exist: %s" % ', '.join(difference))
        if self.grant_type == "authorization_code":
            self._validate_authorization_code()
        elif self.grant_type == "refresh_token":
            self._validate_refresh_token()
        elif self.grant_type == "password":
            self._validate_password()
        elif self.grant_type == "client_credentials":
            self._validate_client_credentials()
        else:
            raise UnsupportedGrantType('Unable to validate grant type.')

    @staticmethod
    def _is_valid_redirect_uri(uri):
        if not isinstance(uri, str) or not uri or any(c.isspace() or not c.isprintable() for c in uri):
            return False
        try:
            parts = urlsplit(uri)
            _ = parts.port  # Validate the port, if present.
            uri.encode('utf-8')
            if parts.hostname:
                parts.hostname.encode('idna')
            return (parts.scheme.lower() in ('http', 'https') and bool(parts.hostname)
                    and parts.username is None and parts.password is None and not parts.fragment)
        except (ValueError, UnicodeError):
            return False

    def _validate_access_credentials(self):
        """Validate the request's access credentials."""
        authorization = self.request.META.get('HTTP_AUTHORIZATION')
        if authorization is not None:
            if not compare_digest(self._basic_secret.encode('utf-8'), self.client.secret.encode('utf-8')):
                raise InvalidClient('Client authentication failed.')
        elif not isinstance(self.client_secret, str) or not compare_digest(
            self.client_secret.encode('utf-8'), self.client.secret.encode('utf-8')
        ):
            raise InvalidClient('Client authentication failed.')

    def _validate_client_credentials(self):
        """Validate a client_credentials request."""

    def _validate_authorization_code(self):
        """Validate an authorization_code request."""
        if self.code_key is None:
            raise InvalidRequest('No code_key provided')
        try:
            self.code = Code.objects.get(key=self.code_key)
        except Code.DoesNotExist:
            raise InvalidRequest('No such code: %s' % self.code_key)
        if self.code.client_id != self.client.pk:
            raise InvalidGrant('Authorization code was issued to another client.')
        now = TimestampGenerator()()
        if self.code.expire < now:
            raise InvalidGrant("Provided code is expired")
        self.scope = set([x.key for x in self.code.scope.all()])
        if self.redirect_uri is None:
            raise InvalidRequest('No redirect_uri')
        if not self._is_valid_redirect_uri(self.code.redirect_uri):
            raise InvalidGrant('Invalid authorization code redirect_uri.')
        if normalize(self.redirect_uri) != normalize(self.code.redirect_uri):
            raise InvalidRequest("redirect_uri doesn't match")
        if not absolute_http_url_re.match(self.redirect_uri):
            raise InvalidRequest('Absolute URI required for redirect_uri')

    def _validate_password(self):
        """Validate a password request."""
        if self.username is None and self.email is None:
            raise InvalidRequest('No username')
        if self.password is None:
            raise InvalidRequest('No password')
        if self.scope is not None:
            access_ranges = AccessRange.objects.filter(key__in=self.scope)
            access_ranges = set(access_ranges.values_list('key', flat=True))
            difference = access_ranges.symmetric_difference(self.scope)
            if len(difference) != 0:
                raise InvalidScope("""Following access ranges do not
                    exist: %s""" % ', '.join(difference))
            if self.authorized_scope is not None:
                new_scope = self.scope - self.authorized_scope
                if len(new_scope) > 0:
                    raise InvalidScope(
                        "Invalid scope request: %s" % ', '.join(new_scope))
        if self.username is not None:
            user = authenticate(username=self.username, password=self.password)
        else:
            user = authenticate(email=self.email, password=self.password)
        if user is not None:
            if not user.is_active:
                raise InvalidRequest('Inactive user.')
        else:
            raise InvalidRequest('User authentication failed.')
        self.user = user

    def _validate_refresh_token(self):
        """Validate a refresh token request."""
        if self.refresh_token is None:
            raise InvalidRequest('No refresh_token')
        try:
            self.access_token = AccessToken.objects.get(
                refresh_token=self.refresh_token)
        except AccessToken.DoesNotExist:
            raise InvalidRequest('No such refresh token: %s' % self.refresh_token)

        if self.access_token.client_id != self.client.pk:
            raise InvalidGrant('Refresh token was issued to another client.')
        if not self.access_token.refreshable:
            raise InvalidGrant("Access token is not refreshable.")
        if self.scope is not None:
            access_ranges = set([x.key for x in self.access_token.scope.all()])
            new_scope = self.scope - access_ranges
            if len(new_scope) > 0:
                raise InvalidScope("Refresh request requested scopes beyond initial grant: %s" % new_scope)

    def error_response(self):
        """In the event of an error, return a Django HttpResponse
        with the appropriate JSON encoded error parameters.

        *Returns HttpResponse*"""
        if self.error is not None:
            e = self.error
        else:
            e = InvalidRequest("Access Denied.")
        data = {'error': e.error, 'error_description': u'%s' % text_type(e)}
        json_data = json.dumps(data)
        if self.callback is not None:
            json_data = "%s(%s);" % (self.callback, json_data)
            response = HttpResponse(
                content=json_data,
                content_type='application/json',
                status=401 if isinstance(self.error, InvalidClient) else 400)
            if isinstance(self.error, InvalidClient) and self.request.META.get('HTTP_AUTHORIZATION', '').lower().split(maxsplit=1)[:1] == ['basic']:
                response['WWW-Authenticate'] = 'Basic realm="oauth2app"'
            return response
        else:
            response = HttpResponse(
                content=json_data,
                content_type='application/json')
            if isinstance(self.error, InvalidClient):
                response.status_code = 401
                if self.request.META.get('HTTP_AUTHORIZATION', '').lower().split(maxsplit=1)[:1] == ['basic']:
                    response['WWW-Authenticate'] = 'Basic realm="oauth2app"'
            else:
                response.status_code = 400
            return response

    def grant_response(self):
        """Returns a JSON formatted authorization code."""
        if not self.valid:
            raise UnvalidatedRequest("This request is invalid or has not been validated.")
        if self.grant_type == "authorization_code":
            access_token = self._get_authorization_code_token()
        elif self.grant_type == "refresh_token":
            access_token = self._get_refresh_token()
        elif self.grant_type == "password":
            access_token = self._get_password_token()
        elif self.grant_type == "client_credentials":
            access_token = self._get_client_credentials_token()
        data = {
            'access_token': access_token.token,
            'expires_in': ACCESS_TOKEN_EXPIRATION}
        if self.authentication_method == MAC:
            data["token_type"] = "mac"
            data["mac_key"] = access_token.mac_key
            data["mac_algorithm"] = "hmac-sha-256"
        elif self.authentication_method == BEARER:
            data["token_type"] = "bearer"
        if access_token.refreshable:
            data['refresh_token'] = access_token.refresh_token
        if self.scope is not None:
            data['scope'] = ' '.join(self.scope)
        json_data = json.dumps(data)
        if self.callback is not None:
            json_data = "%s(%s);" % (self.callback, json_data)
        response = HttpResponse(
            content=json_data,
            content_type='application/json')
        response['Cache-Control'] = 'no-store'
        return response

    def _get_authorization_code_token(self):
        """Generate an access token after authorization_code authorization."""
        access_token = AccessToken.objects.create(
            user=self.code.user,
            client=self.client,
            refreshable=self.refreshable)
        if self.authentication_method == MAC:
            access_token.mac_key = KeyGenerator(MAC_KEY_LENGTH)()
        access_ranges = AccessRange.objects.filter(key__in=self.scope) if self.scope else []
        access_token.scope.set(access_ranges)
        access_token.save()
        self.code.delete()
        return access_token

    def _get_password_token(self):
        """Generate an access token after password authorization."""
        access_token = AccessToken.objects.create(
            user=self.user,
            client=self.client,
            refreshable=self.refreshable)
        if self.authentication_method == MAC:
            access_token.mac_key = KeyGenerator(MAC_KEY_LENGTH)()
        access_ranges = AccessRange.objects.filter(key__in=self.scope) if self.scope else []
        access_token.scope.set(access_ranges)
        access_token.save()
        return access_token

    def _get_refresh_token(self):
        """Generate an access token after refresh authorization."""
        self.access_token.refresh_token = KeyGenerator(REFRESH_TOKEN_LENGTH)()
        self.access_token.expire = TimestampGenerator(ACCESS_TOKEN_EXPIRATION)()
        if self.scope:
            self.access_token.scope.set(AccessRange.objects.filter(key__in=self.scope))
        elif not self.access_token.scope.exists():
            self.access_token.scope.set([])
        self.access_token.save()
        return self.access_token

    def _get_client_credentials_token(self):
        """Generate an access token after client_credentials authorization."""
        access_token = AccessToken.objects.create(
            user=self.client.user,
            client=self.client,
            refreshable=self.refreshable)
        if self.authentication_method == MAC:
            access_token.mac_key = KeyGenerator(MAC_KEY_LENGTH)()
        access_ranges = AccessRange.objects.filter(key__in=self.scope) if self.scope else []
        access_token.scope.set(access_ranges)
        access_token.save()
        return access_token
