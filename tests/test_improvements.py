"""Tests for the improved detector, the chatbot and the API routes.
Run all tests with:  python -m unittest discover -s tests -v
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402
from chatbot import get_reply, offline_reply, redact  # noqa: E402
from detector import analyse_message  # noqa: E402


def labels(result):
    return [i['label'] for i in result['indicators']]


class DetectorTests(unittest.TestCase):
    def test_lookalike_wallet_link_is_high_risk(self):
        r = analyse_message('eSewa: your KYC has expired. Verify within 24 hours at http://esewa-verify.xyz or your account will be blocked.')
        self.assertEqual(r['risk'], 'High')
        self.assertTrue(any('not its official website' in l for l in labels(r)))
        self.assertTrue(any('.xyz' in l for l in labels(r)))

    def test_official_domain_is_not_called_lookalike(self):
        r = analyse_message('Visit https://esewa.com.np for help.')
        self.assertFalse(any('not its official website' in l for l in labels(r)))

    def test_url_shortener_flagged(self):
        r = analyse_message('Track your parcel: bit.ly/abc123')
        self.assertTrue(any('shortener' in l for l in labels(r)))

    def test_remote_access_request_flagged(self):
        r = analyse_message('Please install AnyDesk so our bank officer can fix your account.')
        self.assertIn('Asks you to install an app or give remote access', labels(r))

    def test_nepali_otp_request_detected(self):
        r = analyse_message('तपाईंको ओटीपी तुरुन्त पठाउनुहोस्')
        self.assertIn('Requests an OTP or verification code', labels(r))
        self.assertIn('Uses urgent or threatening language', labels(r))

    def test_evidence_shows_matched_text(self):
        r = analyse_message('Please share your OTP now')
        otp = next(i for i in r['indicators'] if i['label'].startswith('Requests an OTP'))
        self.assertIn('OTP', otp['evidence'])

    def test_indicators_sorted_by_points(self):
        r = analyse_message('URGENT: share your OTP with the bank')
        points = [i['points'] for i in r['indicators']]
        self.assertEqual(points, sorted(points, reverse=True))

    def test_ordinary_message_is_low(self):
        r = analyse_message('Hi! Are we still meeting for tea at 4 tomorrow?')
        self.assertEqual(r['risk'], 'Low')
        self.assertEqual(r['indicators'], [])


class ChatbotTests(unittest.TestCase):
    def test_redact_masks_secrets(self):
        out = redact('My OTP is 482913, email ram@gmail.com, card 4111 1111 1111 1111, password: hunter2')
        for secret in ['482913', 'ram@gmail.com', '4111', 'hunter2']:
            self.assertNotIn(secret, out)

    def test_offline_otp_steps(self):
        reply = offline_reply('I shared my OTP with someone, what now?')
        self.assertIn('bank', reply.lower())

    def test_offline_explains_last_result(self):
        analysis = analyse_message('You have won a lottery! Pay the processing fee now.')
        reply = offline_reply('Explain my last result', analysis)
        self.assertIn(analysis['risk'], reply)

    def test_offline_analyses_pasted_message(self):
        reply = offline_reply('Dear customer, your Khalti wallet will be blocked. Share your OTP immediately to keep it active today.')
        self.assertIn('risk', reply.lower())

    def test_unknown_question_gets_help_menu(self):
        self.assertIn('phishing', offline_reply('blah').lower())

    def test_no_key_uses_offline_mode(self):
        with mock.patch.dict(os.environ, {'AI_API_KEY': ''}):
            self.assertEqual(get_reply('What is phishing?')['source'], 'offline')

    def test_ai_failure_falls_back_to_offline(self):
        import urllib.error
        with mock.patch.dict(os.environ, {'AI_API_KEY': 'test-key'}), \
             mock.patch('chatbot._call_ai', side_effect=urllib.error.URLError('no internet')):
            result = get_reply('What is phishing?')
        self.assertEqual(result['source'], 'offline')
        self.assertIn('notice', result)

    def test_ai_reply_used_when_available(self):
        with mock.patch.dict(os.environ, {'AI_API_KEY': 'test-key'}), \
             mock.patch('chatbot._call_ai', return_value='AI answer'):
            self.assertEqual(get_reply('hi'), {'reply': 'AI answer', 'source': 'ai'})


class ApiTests(unittest.TestCase):
    def setUp(self):
        app_module._hits.clear()
        self.client = app_module.app.test_client()

    def test_chat_requires_message(self):
        self.assertEqual(self.client.post('/api/chat', json={}).status_code, 400)

    def test_chat_rejects_long_message(self):
        self.assertEqual(self.client.post('/api/chat', json={'message': 'a' * 1001}).status_code, 400)

    def test_chat_returns_reply(self):
        with mock.patch.dict(os.environ, {'AI_API_KEY': ''}):
            res = self.client.post('/api/chat', json={'message': 'How do I report a scam?'})
        self.assertEqual(res.status_code, 200)
        self.assertIn('Cyber Bureau', res.get_json()['reply'])

    def test_chat_rate_limit(self):
        with mock.patch.dict(os.environ, {'AI_API_KEY': ''}):
            codes = [self.client.post('/api/chat', json={'message': 'hi'}).status_code for _ in range(21)]
        self.assertEqual(codes[-1], 429)

    def test_security_headers(self):
        res = self.client.get('/health')
        self.assertEqual(res.headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(res.headers['X-Frame-Options'], 'DENY')

    def test_home_page_loads(self):
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'CyberSafe', res.data)
        self.assertIn(b'chat.js', res.data)

    def test_new_incident_available(self):
        ids = [i['id'] for i in self.client.get('/api/incidents').get_json()]
        self.assertIn('remote_access', ids)


if __name__ == '__main__':
    unittest.main()
