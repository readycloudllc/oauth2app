import base64
import json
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
        for grant in ('authorization_code', 'refresh_token', 'client_credentials'):
            with self.subTest(grant=grant):
                response = self.post_token({'grant_type': grant, **self.credentials})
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

    def test_invalid_basic_credentials__with_callback__should_return_basic_challenge(self):
        response = self.post_token(
            {'grant_type': 'client_credentials', 'callback': 'callback'},
            self.basic(secret='wrong'),
        )

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response['WWW-Authenticate'], 'Basic realm="oauth2app"')

    def test_bad_client_credentials__should_fail_before_redirect_and_scope_validation(self):
        self.client_app.redirect_uris = []
        self.client_app.save()
        response = self.post_token({'grant_type': 'authorization_code', 'client_id': self.client_app.key,
                                    'client_secret': 'wrong', 'scope': 'unknown'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_client')

    def test_malformed_basic__should_return_invalid_client_with_challenge(self):
        for header in ('Basic', 'Basic ', 'Basic invalid', 'Basic a b', 'Bearer abc', 'Basic é'):
            with self.subTest(header=header):
                response = self.post_token({'grant_type': 'client_credentials'}, header)
                self.assertEqual(response.status_code, 401)
                self.assertEqual(json.loads(response.content)['error'], 'invalid_client')
                if header.lower().startswith('basic '):
                    self.assertEqual(response['WWW-Authenticate'], 'Basic realm="oauth2app"')

    def test_missing_and_incorrect_credentials__should_return_invalid_client(self):
        for secret in (None, '', 'wrong'):
            for grant in ('client_credentials',):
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

    def test_password_grant__should_be_unsupported_without_issuing_token(self):
        response = self.post_token({'grant_type': 'password', **self.credentials,
                                    'username': self.user.username, 'password': 'password'})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content)['error'], 'unsupported_grant_type')
        self.assertEqual(AccessToken.objects.count(), 0)

    def test_basic_credentials__should_decode_form_encoded_client_id_and_secret(self):
        self.client_app.key = 'client+key'
        self.client_app.secret = 'secret+value'
        self.client_app.save()
        self.client_app.refresh_from_db()
        response = self.post_token({'grant_type': 'client_credentials'}, self.basic('client%2Bkey', 'secret%2Bvalue'))
        self.assertEqual(response.status_code, 200)

    def test_basic_with_body_secret__should_reject_ambiguous_authentication(self):
        response = self.post_token({'grant_type': 'client_credentials', 'client_id': self.client_app.key,
                                    'client_secret': self.client_app.secret}, self.basic())
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_request')

    def test_mismatched_basic_and_body_client_id__should_reject_ambiguous_authentication(self):
        response = self.post_token({'grant_type': 'client_credentials', 'client_id': 'another-client'}, self.basic())
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_request')

    def test_non_basic_header_with_body_credentials__should_reject_client(self):
        response = self.post_token({'grant_type': 'client_credentials', **self.credentials}, 'Bearer token')
        self.assertEqual(response.status_code, 401)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_client')

    def test_token_request__get_query_credentials__should_not_issue_token(self):
        request = self.factory.get('/token', {'grant_type': 'client_credentials', **self.credentials})
        response = TokenGenerator()(request)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(AccessToken.objects.count(), 0)

    def test_token_request__using_head__should_require_post_without_issuing_token(self):
        request = self.factory.head('/token')

        response = TokenGenerator()(request)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content), {
            'error': 'invalid_request',
            'error_description': 'Token requests must use POST.',
        })
        self.assertEqual(AccessToken.objects.count(), 0)

    def test_client_credentials__without_redirect_uri__should_issue_token(self):
        self.client_app.redirect_uris = []
        self.client_app.save()
        response = self.post_token({'grant_type': 'client_credentials', **self.credentials})
        self.assertEqual(response.status_code, 200)

    def test_authorization_code__without_valid_redirect__should_return_invalid_request(self):
        for uris in (None, [], [''], ['not-a-url'], ['https://example.com/a b'], [None], {}, 'https://example.com'):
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

    def test_refresh_token__with_existing_scope__should_update_scope(self):
        from oauth2app.oauth2app.models import AccessRange
        first = AccessRange.objects.create(key='first')
        second = AccessRange.objects.create(key='second')
        token = AccessToken.objects.create(client=self.client_app, user=self.user)
        token.scope.add(first)
        token.scope.add(second)
        response = self.post_token({'grant_type': 'refresh_token', **self.credentials,
                                    'refresh_token': token.refresh_token, 'scope': 'first'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(token.scope.values_list('key', flat=True)), {'first'})
        self.assertNotIn(second.key, token.scope.values_list('key', flat=True))

    def test_refresh_token__for_another_client__should_not_refresh(self):
        other = Client.objects.create(name='Other', user=self.user, redirect_uris=[])
        token = AccessToken.objects.create(client=other, user=self.user)
        response = self.post_token({'grant_type': 'refresh_token', **self.credentials, 'refresh_token': token.refresh_token})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content)['error'], 'invalid_grant')
