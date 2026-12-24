"""Explainable, rule-based warning-sign detector for CyberSafe Nepal.

Each rule adds points when one of its patterns matches. The total score
is mapped to a risk level (0-2 Low, 3-5 Medium, 6+ High). These are
prototype thresholds, not validated probabilities.

Every indicator returns the exact text that triggered it ("evidence"),
so users can see *why* a message was flagged.
"""
import re
from urllib.parse import urlparse

# (label, points, patterns, explanation)
# English patterns use word boundaries; Nepali (Devanagari) patterns are plain
# substrings because \b does not work reliably with Devanagari vowel signs.
RULES = [
    ('Requests an OTP or verification code', 3,
     [r'\botp\b', r'one[- ]time password', r'verification code', r'share (your )?(code|pin)',
      r'\bpin (number|code)\b', 'ओटीपी', 'कोड पठाउनुहोस्'],
     'Never share one-time codes with another person. Banks and wallets will never ask for them.'),

    ('Requests a password or login details', 3,
     [r'\bpassword\b', r'login details', r'account credentials', r'confirm your account',
      r'\bmpin\b', r'\btpin\b', 'पासवर्ड'],
     'Requests for passwords through messages are a serious warning sign.'),

    ('Asks you to update KYC or re-verify an account', 2,
     [r'\bkyc\b', r're-?verify your (account|wallet)', r'update your (account|wallet|details)',
      r'account (verification|update) (required|pending)'],
     'Fake "KYC update" messages are a common way to steal wallet and bank logins. Update details only inside the official app.'),

    ('Requests money or an advance payment', 2,
     [r'pay (now|immediately|first)', r'advance payment', r'send (the )?(money|payment|fee)',
      r'processing fee', r'registration fee', r'(security|release|customs|delivery) (fee|charge)',
      'शुल्क', 'भुक्तानी गर्नुहोस्'],
     'Unexpected advance-payment requests need independent verification.'),

    ('Asks you to install an app or give remote access', 3,
     [r'\banydesk\b', r'\bteamviewer\b', r'quick ?support', r'screen ?shar(e|ing)',
      r'install (this|the following|our) app', r'download (this|the) (app|apk)', r'\.apk\b'],
     'Remote-access and unknown apps can let scammers control your phone or read your codes.'),

    ('Uses urgent or threatening language', 1,
     [r'immediately', r'act now', r'urgent', r'expires? today', r'last warning', r'within 24 hours',
      r'account will be (blocked|suspended|closed|deactivated)', r'legal action', 'तुरुन्त'],
     'Pressure to act quickly can stop people from checking a request.'),

    ('Claims you have won a prize or reward', 2,
     [r'you (have )?won', r'claim your (prize|reward|gift)', r'lottery winner', r'lucky (draw|winner)',
      r'congratulations', r'cash ?back reward', 'बधाई छ', 'चिट्ठा', 'इनाम'],
     'Unexpected prizes may be used to obtain fees or personal information.'),

    ('Offers easy money or a job that seems too good to be true', 2,
     [r'earn (rs\.?|npr|\$|money)', r'daily (income|earning)', r'work from home and earn',
      r'no experience (needed|required)', r'part[- ]time job.*(earn|income)', r'guaranteed (income|returns|profit)',
      r'double your (money|investment)', r'visa (processing|guarantee)'],
     'Fake job and investment offers often ask for fees or personal documents later.'),

    ('Mentions an organisation that could be impersonated', 1,
     [r'\bbank\b', r'\bpolice\b', r'\bgovernment\b', r'customs', r'delivery company',
      r'\besewa\b', r'\bkhalti\b', r'\bime ?pay\b', r'\bfonepay\b', r'connect ?ips',
      r'nepal telecom', r'\bntc\b', r'\bncell\b', r'\bdaraz\b', r'rastra bank', r'\bnrb\b',
      r'dv lottery', 'बैंक', 'प्रहरी'],
     'Verify the message using contact details from the organisation’s official source.'),

    ('Requests sensitive personal or financial information', 3,
     [r'citizenship (number|card|copy)', r'card number', r'\bcvv\b', r'bank details', r'personal information',
      r'date of birth', r'passport (number|copy)', 'नागरिकता'],
     'Be cautious about sharing personal or financial information in unsolicited messages.'),
]

# Matches links with http(s):// or www., and also bare domains such as bit.ly/abc or esewa.com.np
URL = re.compile(
    r'(?i)\b(?:https?://|www\.)[^\s<>"\']+'
    r'|\b(?:[a-z0-9-]+\.)+(?:com|net|org|np|ly|me|io|co|in|info|gl|gd|at|cc|id|site|online|shop|'
    r'xyz|top|click|link|live|icu|buzz|rest|cfd|sbs|tk|ml|ga|cf|gq|zip|mov|cyou|monster)\b(?:/[^\s<>"\']*)?')

URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly',
    'rb.gy', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 's.id', 'v.gd',
}
SUSPICIOUS_TLDS = {
    'xyz', 'top', 'click', 'link', 'live', 'icu', 'buzz', 'rest', 'cfd', 'sbs',
    'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'cyou', 'monster',
}
# Brand keyword -> official domains. A link that mentions a brand but is not on
# one of its official domains is a classic look-alike trick (e.g. esewa-verify.xyz).
OFFICIAL_DOMAINS = {
    'esewa': ['esewa.com.np'],
    'khalti': ['khalti.com'],
    'daraz': ['daraz.com.np'],
    'ncell': ['ncell.axiata.com', 'ncell.com.np'],
    'nepalpolice': ['nepalpolice.gov.np'],
    'facebook': ['facebook.com', 'fb.com'],
    'instagram': ['instagram.com'],
    'whatsapp': ['whatsapp.com', 'wa.me'],
    'paypal': ['paypal.com'],
}


def _is_on_domain(host, domain):
    return host == domain or host.endswith('.' + domain)


def _url_warnings(raw):
    """Return (warning, points) pairs for one URL. The URL is never visited."""
    parsed = urlparse(raw if '://' in raw else 'http://' + raw)
    host = (parsed.hostname or '').lower().rstrip('.')
    warnings = []

    if host.startswith('xn--') or '.xn--' in host:
        warnings.append(('Link uses an internationalised/punycode domain.', 1))
    if re.fullmatch(r'[0-9.]+', host):
        warnings.append(('Link uses a numeric IP address instead of a name.', 1))
    if host.count('-') >= 2:
        warnings.append(('Link domain contains several hyphens.', 1))
    if '@' in (parsed.netloc or ''):
        warnings.append(('Link contains "@", which can hide the real destination.', 2))
    if host in URL_SHORTENERS:
        warnings.append(('Link uses a URL shortener that hides the real destination.', 1))
    if host.rsplit('.', 1)[-1] in SUSPICIOUS_TLDS:
        warnings.append((f'Link uses a domain ending (.{host.rsplit(".", 1)[-1]}) often abused by scammers.', 1))
    if host.count('.') >= 4:
        warnings.append(('Link has an unusually long chain of subdomains.', 1))
    if raw.lower().startswith('http://'):
        warnings.append(('Link is not secure (http instead of https).', 1))

    compact_host = host.replace('-', '').replace('.', '')
    for brand, domains in OFFICIAL_DOMAINS.items():
        if brand in compact_host and not any(_is_on_domain(host, d) for d in domains):
            warnings.append((f'Link mentions "{brand}" but is not its official website ({domains[0]}).', 2))
            break
    return host, warnings


def analyse_message(message):
    indicators = []
    score = 0

    for label, points, patterns, explanation in RULES:
        evidence = []
        for p in patterns:
            m = re.search(p, message, re.I)
            if m and m.group(0) not in evidence:
                evidence.append(m.group(0))
        if evidence:
            indicators.append({'label': label, 'explanation': explanation,
                               'points': points, 'evidence': evidence})
            score += points

    urls = URL.findall(message)
    if urls:
        indicators.append({'label': f'Contains {len(urls)} link(s)',
                           'explanation': 'Do not open unexpected links. Verify the sender and domain independently.',
                           'points': 1, 'evidence': urls[:5]})
        score += 1
        for raw in urls:
            host, warnings = _url_warnings(raw)
            for warning, pts in warnings:
                indicators.append({'label': warning,
                                   'explanation': 'This heuristic is only a warning sign; the tool does not visit the link.',
                                   'points': pts, 'evidence': [host or raw]})
                score += pts

    risk = 'High' if score >= 6 else 'Medium' if score >= 3 else 'Low'
    summary = {
        'High': 'Several warning signs were detected. Treat the message as suspicious until independently verified.',
        'Medium': 'Some warning signs were detected. Verify the request before responding.',
        'Low': 'Few warning signs were detected. This does not prove the message is safe.',
    }[risk]
    if not indicators:
        summary = 'No indicators from this limited rule set were detected. This does not prove the message is genuine.'

    # Highest-impact indicators first, so the most important reason is shown at the top.
    indicators.sort(key=lambda i: i['points'], reverse=True)

    return {
        'risk': risk,
        'score': score,
        'summary': summary,
        'indicators': indicators,
        'links_found': len(urls),
        'disclaimer': 'Educational prototype only. It can miss scams and can flag legitimate messages. '
                      'Verify important requests through official channels.',
    }
