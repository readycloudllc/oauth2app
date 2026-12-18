import base64
import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import RequestFactory, TestCase

from oauth2app.oauth2app.models import AccessToken, Client, Code
from oauth2app.oauth2app.token import TokenGenerator


class TokenSecurityTestCase(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(username='oauth-test', password='password')
        self.client_app = Client.objects.create(
            name='Test client', user=self.user, key='client-key', secret='client-secret',
            redirect_uris=['https://example.com/callback'],
        )
        self.factory = RequestFactory()
        self.credentials = {'client_id': self.client_app.key, 'client_secret': self.client_app.secret}

    def post_token(self, data, header=None):
        extra = {} if header is None else {'HTTP_AUTHORIZATION': header}
        request = self.factory.post('/token', data, **extra)
        return TokenGenerator()(request)

    def basic(self, key='client-key', secret='client-secret'):
        value = base64.b64encode(f'{key}:{secret}'.encode()).decode()
        return f'Basic {value}'

    def test_disabled_client__for_all_grants__should_fail_before_redirect_or_grant_validation(self):
        self.client_app.approved = False
        self.client_app.redirect_uris = []
        self.client_app.save()
        for grant in ('authorization_code', 'refresh_token', 'password', 'client_credentials'):
            with self.subTest(grant=grant):
                response = self.post_token({'grant_type': grant, **self.credentials}, self.basic())
                self.assertEqual(response.status_code, 401)
                self.assertEqual(json.loads(response.content)['error'], 'invalid_client')
        self.assertEqual(AccessToken.objects.count(), 0)

    def test_unknown_client__should_return_invalid_client(self):
        response = self.post_token({'grant_type': 'client_credentials', 'client_id': 'unknown', 'client_secret': 'wrong'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_client')

    def test_missing_client_id__should_return_invalid_client(self):
        response = self.post_token({'grant_type': 'client_credentials'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_client')

    def test_invalid_client__with_callback__should_return_401(self):
        response = self.post_token({'grant_type': 'client_credentials', 'callback': 'callback'})
        self.assertEqual(response.status_code, 401)
        self.assertIn(b'invalid_client', response.content)

    def test_bad_client_credentials__should_fail_before_redirect_and_scope_validation(self):
        self.client_app.redirect_uris = []
        self.client_app.save()
        response = self.post_token({'grant_type': 'authorization_code', 'client_id': self.client_app.key,
                                    'client_secret': 'wrong', 'scope': 'unknown'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_client')

    def test_malformed_basic__for_password_and_client_credentials__should_return_invalid_client(self):
        for grant in ('password', 'client_credentials'):
            for header in ('', ' ', 'Basic', 'Basic ', 'Basic invalid', 'Basic a b', 'Bearer abc', 'Basic é'):
                with self.subTest(grant=grant, header=header):
                    response = self.post_token({'grant_type': grant, 'client_id': self.client_app.key,
                                                'username': 'oauth-test', 'password': 'password'}, header)
                    self.assertEqual(response.status_code, 401)
                    self.assertEqual(json.loads(response.content)['error'], 'invalid_client')

    def test_missing_and_incorrect_credentials__should_return_invalid_client(self):
        for secret in (None, '', 'wrong'):
            for grant in ('password', 'client_credentials'):
                with self.subTest(grant=grant, secret=secret):
                    data = {'grant_type': grant, 'client_id': self.client_app.key,
                            'username': 'oauth-test', 'password': 'password'}
                    if secret is not None:
                        data['client_secret'] = secret
                    response = self.post_token(data)
                    self.assertEqual(response.status_code, 401)
                    self.assertEqual(json.loads(response.content)['error'], 'invalid_client')

    def test_valid_basic__for_client_credentials__should_issue_token(self):
        response = self.post_token({'grant_type': 'client_credentials', 'client_id': self.client_app.key}, self.basic())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(AccessToken.objects.get(token=json.loads(response.content)['access_token']).client, self.client_app)

    def test_valid_basic__without_body_client_id__should_issue_token(self):
        response = self.post_token({'grant_type': 'client_credentials'}, self.basic())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(AccessToken.objects.get(token=json.loads(response.content)['access_token']).client, self.client_app)

    @patch('oauth2app.oauth2app.token.authenticate')
    def test_valid_basic__for_password_grant__should_issue_token(self, authenticate):
        authenticate.return_value = self.user
        response = self.post_token({'grant_type': 'password', 'client_id': self.client_app.key,
                                    'username': self.user.username, 'password': 'password'}, self.basic())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(AccessToken.objects.get(token=json.loads(response.content)['access_token']).user, self.user)

    def test_password_grant__with_body_secret_only__should_require_basic(self):
        response = self.post_token({'grant_type': 'password', **self.credentials,
                                    'username': self.user.username, 'password': 'password'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_client')

    def test_client_credentials__without_redirect_uri__should_issue_token(self):
        self.client_app.redirect_uris = []
        self.client_app.save()
        response = self.post_token({'grant_type': 'client_credentials', **self.credentials})
        self.assertEqual(response.status_code, 200)

    def test_authorization_code__without_valid_redirect__should_return_invalid_request(self):
        for uris in (None, [], [''], ['not-a-url'], [None], {}, 'https://example.com'):
            with self.subTest(uris=uris):
                self.client_app.redirect_uris = uris
                self.client_app.save()
                response = self.post_token({'grant_type': 'authorization_code', **self.credentials, 'code': 'code'})
                self.assertEqual(response.status_code, 400)
                self.assertEqual(json.loads(response.content)['error'], 'invalid_request')

    def test_authorization_code__for_another_client__should_not_issue_token(self):
        other = Client.objects.create(name='Other', user=self.user, redirect_uris=['https://example.com/callback'])
        code = Code.objects.create(client=other, user=self.user, redirect_uri='https://example.com/callback')
        response = self.post_token({'grant_type': 'authorization_code', **self.credentials, 'code': code.key})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_grant')
        self.assertTrue(Code.objects.filter(pk=code.pk).exists())

    def test_authorization_code__with_valid_default_redirect__should_issue_token(self):
        code = Code.objects.create(client=self.client_app, user=self.user, redirect_uri='https://example.com/callback')
        response = self.post_token({'grant_type': 'authorization_code', **self.credentials, 'code': code.key})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(AccessToken.objects.get(token=json.loads(response.content)['access_token']).client, self.client_app)
        self.assertFalse(Code.objects.filter(pk=code.pk).exists())

    def test_refresh_token__for_own_client__should_refresh(self):
        token = AccessToken.objects.create(client=self.client_app, user=self.user)
        previous_refresh_token = token.refresh_token
        response = self.post_token({'grant_type': 'refresh_token', **self.credentials, 'refresh_token': previous_refresh_token})
        self.assertEqual(response.status_code, 200)
        token.refresh_from_db()
        self.assertNotEqual(token.refresh_token, previous_refresh_token)

    def test_refresh_token__for_another_client__should_not_refresh(self):
        other = Client.objects.create(name='Other', user=self.user, redirect_uris=[])
        token = AccessToken.objects.create(client=other, user=self.user)
        response = self.post_token({'grant_type': 'refresh_token', **self.credentials, 'refresh_token': token.refresh_token})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_grant')
