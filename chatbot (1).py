"""CyberSafe Assistant: the chatbot behind /api/chat.

Two modes, chosen automatically:
  * AI mode      - used when AI_API_KEY is set in .env. Calls any
                   OpenAI-compatible chat API (default: Google Gemini).
  * Offline mode - used when there is no key, no internet, or the AI fails.
                   Answers common questions from built-in guidance, so the
                   chatbot always works (useful for demos and viva).

Privacy: numbers, emails and anything after "password"/"pin" are masked
before a message is sent to the AI service.
"""
import json
import os
import re
import time
import urllib.error
import urllib.request

from detector import analyse_message
from incident_guidance import INCIDENTS

MAX_MESSAGE_CHARS = 1000
MAX_HISTORY_TURNS = 6

SYSTEM_PROMPT = """You are CyberSafe Assistant, the chatbot inside CyberSafe Nepal, an educational
cyber-safety website made as a final-year university project in Nepal.

Your job: help everyday people in Nepal stay safe online. Topics you cover: phishing and scam
messages, fake links, OTP and password safety, wallet and banking scams (eSewa, Khalti, banks),
fake job and lottery offers, hacked accounts, online shopping scams, privacy and safe settings,
and what to do after an incident.

Rules:
- Use simple, friendly English. Keep answers short: under 150 words, with short bullet points when listing steps.
- Never ask the user for passwords, OTPs, PINs, card numbers or other secrets. If they share one, tell them to change it.
- Never say a message or link is definitely safe. You can only point out warning signs.
- If the user lost money, shared an OTP, or their bank/wallet account is affected, tell them FIRST to contact
  their bank or wallet provider immediately through the official app or hotline, and to report to the
  Nepal Police Cyber Bureau. Do not invent phone numbers or web addresses.
- If a question is not about online safety or technology, politely say you can only help with cyber safety.
- Do not give instructions for hacking, bypassing security, or harming others.
- You are an AI and can be wrong. For serious cases, recommend official help."""


# ---------------------------------------------------------------- privacy

def redact(text):
    """Mask secrets before text leaves the server."""
    text = re.sub(r'[\w.+-]+@[\w-]+\.[\w.-]+', '[email removed]', text)
    text = re.sub(r'(?i)\b(password|passcode|pin|mpin|tpin|otp|cvv)\b(\s*(is|:|=)?\s*)\S+',
                  r'\1\2[removed]', text)
    text = re.sub(r'\d[\d\s-]{3,}\d', '[number removed]', text)
    return text


# ---------------------------------------------------------------- AI mode

def ai_enabled():
    return bool(os.getenv('AI_API_KEY', '').strip())


def _analysis_context(analysis):
    if not analysis:
        return None
    labels = [str(i.get('label', '')) for i in analysis.get('indicators', [])][:8]
    return ('The user recently checked a message with the CyberSafe analyser. '
            f"Result: risk={analysis.get('risk')}, score={analysis.get('score')}. "
            f"Warning signs found: {'; '.join(labels) or 'none'}. "
            'If they ask about "my result", explain these warning signs simply and say what to do next.')


def _call_ai(message, history, analysis):
    base_url = os.getenv('AI_BASE_URL', 'https://generativelanguage.googleapis.com/v1beta/openai/').rstrip('/') + '/'
    model = os.getenv('AI_MODEL', 'gemini-3.8-flash')

    messages = [{'role': 'system', 'content': SYSTEM_PROMPT}]
    ctx = _analysis_context(analysis)
    if ctx:
        messages.append({'role': 'system', 'content': ctx})
    for turn in history[-MAX_HISTORY_TURNS:]:
        if turn.get('role') in ('user', 'assistant') and turn.get('content'):
            messages.append({'role': turn['role'], 'content': redact(str(turn['content'])[:MAX_MESSAGE_CHARS])})
    messages.append({'role': 'user', 'content': redact(message)})

    payload = {'model': model, 'messages': messages, 'temperature': 0.3}
    # Less "thinking" = faster replies. Set AI_REASONING_EFFORT to empty in .env to use the model default.
    effort = os.getenv('AI_REASONING_EFFORT', 'low').strip()
    if effort:
        payload['reasoning_effort'] = effort
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        base_url + 'chat/completions', data=body, method='POST',
        headers={'Content-Type': 'application/json',
                 'Authorization': f"Bearer {os.getenv('AI_API_KEY', '').strip()}"})
    timeout = float(os.getenv('AI_TIMEOUT', '45'))
    # Retry once if the AI service is briefly overloaded (429/500/503).
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode())
            break
        except urllib.error.HTTPError as exc:
            if attempt == 0 and exc.code in (429, 500, 503):
                time.sleep(2)
                continue
            raise
    reply = (data['choices'][0]['message'].get('content') or '').strip()
    if not reply:
        raise ValueError('Empty AI reply')
    return reply


# ---------------------------------------------------------------- offline mode

def _steps(incident_id, intro=None):
    inc = INCIDENTS[incident_id]
    lines = [intro or f"**{inc['title']}** — here's what to do:"]
    lines += [f'- {s}' for s in inc['steps']]
    lines.append(f"**Important:** {inc['urgent']}")
    return '\n'.join(lines)


FAQ = [
    # (keywords, answer or callable)
    (['shared otp', 'gave otp', 'gave my otp', 'shared my otp', 'told otp', 'sent otp', 'shared code', 'shared my code'],
     lambda: _steps('shared_otp', 'Act quickly. Here is what to do after sharing an OTP:')),
    (['lost money', 'sent money', 'scammed', 'paid', 'fraud', 'money gone'],
     lambda: _steps('lost_money', 'I’m sorry this happened. Do these steps now:')),
    (['hacked', 'hack', "can't log", 'cant log', 'cannot log', 'locked out', 'someone logged'],
     lambda: _steps('account_hacked')),
    (['clicked', 'opened link', 'opened a link', 'pressed the link'],
     lambda: _steps('clicked_link')),
    (['anydesk', 'teamviewer', 'remote access', 'screen share', 'installed app', 'installed an app'],
     lambda: _steps('remote_access')),
    (['fake job', 'job offer', 'job scam', 'recruiter', 'visa'],
     lambda: _steps('fake_job')),
    (['shopping', 'online order', 'seller', 'parcel', 'delivery'],
     lambda: _steps('shopping_scam')),
    (['report', 'cyber bureau', 'police', 'complain'],
     'To report cybercrime in Nepal:\n- Contact the **Nepal Police Cyber Bureau** using the details on the official Nepal Police website.\n'
     '- If money or a wallet/bank account is involved, contact the provider **first** through its official app or hotline.\n'
     '- Keep screenshots, phone numbers, links and transaction IDs as evidence.'),
    (['what is phishing', 'phishing mean', 'define phishing', 'what is a phishing'],
     '**Phishing** is when a scammer pretends to be someone you trust (a bank, eSewa, Khalti, police, a company) '
     'to trick you into sharing passwords, OTPs or money, or into opening a harmful link.\n'
     'Common signs:\n- Urgent or threatening language\n- Requests for OTP, PIN or password\n- Prizes you never entered\n- Links that look slightly wrong'),
    (['otp'],
     'An **OTP** (one-time password) is a short code that proves it’s really you.\n'
     '- Never share it with anyone, even if they say they are from your bank, eSewa, Khalti or the police.\n'
     '- If you already shared one, ask me "I shared my OTP" for the steps.'),
    (['kyc'],
     'Messages asking you to "update KYC" with a link are a common scam in Nepal.\n'
     '- Don’t click the link or call the number in the message.\n'
     '- Open the official app yourself and check there, or visit the branch.'),
    (['link', 'url', 'website safe', 'fake site'],
     'To check a link **without opening it**:\n- Look at the real domain (e.g. `esewa.com.np`, not `esewa-verify.xyz`)\n'
     '- Be careful of short links (bit.ly), extra hyphens, and odd endings like .xyz or .top\n'
     '- When unsure, type the official address yourself instead of clicking.\n'
     'You can paste the message into the analyser above to see its warning signs.'),
    (['password', 'strong password', '2fa', 'mfa', 'two factor', 'two-factor'],
     'Good password habits:\n- Use a long passphrase (e.g. 4 random words) and a different one for each account\n'
     '- Turn on two-factor authentication (2FA) for email, Facebook, and wallets\n- Consider a password manager\n- Never share passwords by message or call'),
    (['lottery', 'prize', 'won', 'reward', 'gift'],
     'If you get a message saying you won a prize you never entered, it is almost certainly a scam. '
     'Real prizes never ask you to pay a fee or share an OTP. Don’t reply or click any link.'),
    (['hello', 'hi', 'namaste', 'hey'],
     'Namaste! 👋 I’m the CyberSafe Assistant. Ask me about scam messages, OTP safety, hacked accounts, or how to report cybercrime in Nepal.'),
]

DEFAULT_REPLY = ('I can help with online safety. Try asking:\n- "What is phishing?"\n- "I shared my OTP, what should I do?"\n'
                 '- "Is this link safe?"\n- "How do I report a scam in Nepal?"\n'
                 'You can also paste a suspicious message and I’ll point out warning signs.')


def _explain_analysis(analysis):
    lines = [f"Your message was rated **{analysis.get('risk', 'Unknown')} risk** (score {analysis.get('score', 0)})."]
    inds = analysis.get('indicators', [])
    if inds:
        lines.append('Warning signs found:')
        lines += [f"- **{i.get('label')}** — {i.get('explanation')}" for i in inds[:6]]
    lines.append('Next step: don’t reply, click links or share codes. Check with the organisation using its official app or number.')
    return '\n'.join(lines)


def offline_reply(message, analysis=None):
    text = message.lower()

    if analysis and any(k in text for k in ['my result', 'explain', 'why', 'last result', 'this result']):
        return _explain_analysis(analysis)

    # A long pasted message is probably a suspicious SMS/email: analyse it.
    if len(message) > 80:
        result = analyse_message(message)
        if result['indicators']:
            return 'That looks like a message you received. ' + _explain_analysis(result)

    for keywords, answer in FAQ:
        if any(re.search(r'(?<![a-z])' + re.escape(k) + r'(?![a-z])', text) for k in keywords):
            return answer() if callable(answer) else answer
    return DEFAULT_REPLY


# ---------------------------------------------------------------- entry point

def get_reply(message, history=None, analysis=None):
    """Return {'reply': str, 'source': 'ai' | 'offline'}."""
    message = message.strip()[:MAX_MESSAGE_CHARS]
    history = history if isinstance(history, list) else []

    if ai_enabled():
        try:
            return {'reply': _call_ai(message, history, analysis), 'source': 'ai'}
        except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError, json.JSONDecodeError) as exc:
            print(f'[chatbot] AI unavailable, using offline mode: {exc}')
            return {'reply': offline_reply(message, analysis), 'source': 'offline',
                    'notice': 'The AI service is unavailable right now, so this answer comes from built-in guidance.'}
    return {'reply': offline_reply(message, analysis), 'source': 'offline'}
