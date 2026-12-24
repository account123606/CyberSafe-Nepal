import os
import time
from collections import defaultdict, deque

from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request

from chatbot import MAX_MESSAGE_CHARS, ai_enabled, get_reply
from detector import analyse_message
from incident_guidance import INCIDENTS, get_guidance

load_dotenv()  # reads settings such as AI_API_KEY from the .env file

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 64 * 1024  # reject very large requests


# ---------------------------------------------------------------- simple rate limiting
# Protects the AI quota and the server from spam. Stored in memory: fine for a prototype.
_hits = defaultdict(deque)


def rate_limited(key, limit, window=60):
    now = time.time()
    q = _hits[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(now)
    return False


def client_id(bucket):
    return f'{bucket}:{request.remote_addr}'


@app.after_request
def security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    if request.path.startswith('/api/'):
        resp.headers['Cache-Control'] = 'no-store'
    return resp


# ---------------------------------------------------------------- pages

@app.get('/')
def home():
    return render_template('index.html')


# ---------------------------------------------------------------- analyser

@app.post('/api/analyse')
def analyse():
    if rate_limited(client_id('analyse'), 60):
        return jsonify(error='Too many requests. Please wait a minute.'), 429
    data = request.get_json(silent=True) or {}
    message = str(data.get('message', '')).strip()
    if not message:
        return jsonify(error='Please enter a message.'), 400
    if len(message) > 5000:
        return jsonify(error='Maximum 5,000 characters.'), 400
    return jsonify(analyse_message(message))


# ---------------------------------------------------------------- incident guidance

@app.get('/api/incidents')
def incidents():
    return jsonify([{'id': k, 'title': v['title']} for k, v in INCIDENTS.items()])


@app.post('/api/guidance')
def guidance():
    data = request.get_json(silent=True) or {}
    result = get_guidance(str(data.get('incident', '')))
    return (jsonify(result), 200) if result else (jsonify(error='Select a valid incident.'), 400)


# ---------------------------------------------------------------- chatbot

@app.get('/api/chat/status')
def chat_status():
    return jsonify(mode='ai' if ai_enabled() else 'offline')


@app.post('/api/chat')
def chat():
    if rate_limited(client_id('chat'), 20):
        return jsonify(error='You are sending messages too quickly. Please wait a minute.'), 429
    data = request.get_json(silent=True) or {}
    message = str(data.get('message', '')).strip()
    if not message:
        return jsonify(error='Please type a question.'), 400
    if len(message) > MAX_MESSAGE_CHARS:
        return jsonify(error=f'Please keep questions under {MAX_MESSAGE_CHARS} characters.'), 400

    history = data.get('history') if isinstance(data.get('history'), list) else []
    analysis = data.get('analysis') if isinstance(data.get('analysis'), dict) else None
    return jsonify(get_reply(message, history, analysis))


@app.get('/health')
def health():
    return jsonify(status='ok', application='CyberSafe Nepal', chatbot='ai' if ai_enabled() else 'offline')


if __name__ == '__main__':
    app.run(debug=os.getenv('FLASK_DEBUG') == '1')
