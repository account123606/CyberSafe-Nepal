# CyberSafe Nepal
A Flask educational prototype that helps people in Nepal recognise scam and phishing messages. It has three parts:

1. **Message analyser**: explainable, rule-based checks that show *which words or links* triggered each warning.
2. **Incident guidance**: step-by-step advice for common cyber incidents.
3. **CyberSafe Assistant**: an AI chatbot for cyber-safety questions. It still works in **offline mode** without an AI key or internet.

## Requirements
Python 3.10+, VS Code.

## Run on Windows (VS Code terminal)
1. Extract the ZIP and open this folder in VS Code.
2. Create a virtual environment: `py -m venv .venv`
3. Activate it in PowerShell: `.venv\Scripts\Activate.ps1` (or Command Prompt: `.venv\Scripts\activate.bat`).
4. Install: `python -m pip install -r requirements.txt`
5. *(Optional, for AI mode)* Copy `.env.example`, rename the copy to `.env`, and paste your API key (see below).
6. Run: `python app.py`
7. Open `http://127.0.0.1:5000`.
8. Stop with Ctrl+C.

## Turning on the AI chatbot
1. Go to Google AI Studio (https://aistudio.google.com/apikey), sign in and create an API key.
2. Open `.env` and set `AI_API_KEY=your-key-here`.
3. Restart the app. The chat window will show **● AI mode**.

Without a key, the chat window shows **● Offline mode** and answers from built-in guidance. If the AI service fails (no internet, quota reached), the app switches to offline answers automatically and tells the user.

The chatbot uses the OpenAI-compatible chat format, so other providers can be used by changing `AI_BASE_URL` and `AI_MODEL` in `.env`.

**Never commit `.env`** (it is already in `.gitignore`).

## Tests
Run `python -m unittest discover -s tests -v`.

## Evaluation
Run `python evaluate.py` to measure the detector on a labelled dataset. It prints a confusion matrix, accuracy, precision, recall, F1-score and every misclassified message.

```
python evaluate.py                                  # default dataset
python evaluate.py data/my_dataset.csv --threshold High
python evaluate.py --out results/predictions.csv    # save every prediction
```

The dataset is a CSV with the columns `text,label`, where label is `phishing` or `legitimate`.
`data/evaluation_set.csv` contains 30 **synthetic, illustrative** messages written to test the rules. Do not report its results as real-world performance. For the thesis, build a larger, separately labelled set (for example, real scam messages collected with consent with personal details removed, plus genuine messages), ideally created by someone other than the rule author to avoid bias.

## Structure
- `app.py`: Flask routes, API, rate limiting and security headers
- `detector.py`: explainable rule-based text and link analysis
- `chatbot.py`: AI chatbot with privacy redaction and offline fallback
- `incident_guidance.py`: incident scenarios and response steps
- `evaluate.py`: accuracy / precision / recall / F1 evaluation
- `templates/index.html`: page structure (analyser, incident guidance, safety tips)
- `static/css/style.css`, `static/js/app.js`: main page styling and interactions
- `static/css/chat.css`, `static/js/chat.js`: chat window
- `data/evaluation_set.csv`: small labelled evaluation set (synthetic)
- `tests/test_improvements.py`: automated tests for the detector, chatbot and API

## Website features
- **Message checker** with example messages (English and Nepali), a risk meter, the user's message with suspicious words **highlighted**, each warning sign with the exact matched text, and next steps for that risk level.
- **Incident help**: choose what happened to see urgent advice and numbered steps, print them, or ask the AI about it.
- **Safety tips** section and a floating **CyberSafe Assistant** chat window available on every section.
- Responsive (mobile and desktop), keyboard accessible, and works with reduced-motion settings.

## Detection method
Each rule adds points when it matches: OTP/PIN/password requests, fake KYC updates, payment or fee requests, remote-access/app-install requests, urgency, prize claims, too-good-to-be-true jobs or investments, impersonated organisations (including eSewa, Khalti, Ncell, NTC, Daraz and Nepal Police), and sensitive-information requests. Key Nepali (Devanagari) phrases are also detected.

Links are checked **without ever being opened**: punycode, numeric IPs, many hyphens, "@" tricks, URL shorteners, commonly abused domain endings, long subdomain chains, plain http, and **look-alike brand domains** (e.g. `esewa-verify.xyz` mentions eSewa but is not `esewa.com.np`).

Scores: 0–2 Low, 3–5 Medium, 6+ High. These are prototype thresholds, not validated probabilities. Each indicator includes the exact matched text (`evidence`) and indicators are sorted by importance.

## Chatbot design
- **System prompt** limits the assistant to cyber safety, short plain-English answers, and tells it to send urgent financial cases to the bank/wallet provider and the Nepal Police Cyber Bureau. It must never ask for secrets or call a message "definitely safe".
- **Context-aware**: after a user analyses a message, they can ask "Explain my last result" and the chatbot explains those warning signs.
- **Privacy redaction**: numbers (OTPs, card and phone numbers), email addresses and text after words like "password" or "PIN" are masked **before** anything is sent to the AI service.
- **Offline fallback**: keyword-matched answers built from the incident guidance. Long pasted messages are run through the analyser.
- **Abuse protection**: 1,000-character limit, last 6 turns of history only, and 20 messages per minute per user.

## Privacy and limitations
The analyser processes messages in memory and does not save them. When AI mode is on, chat messages (after redaction) are sent to the configured AI provider; free AI tiers may use submitted data to improve their products, so users are warned not to type real passwords, OTPs or bank details. Detection rules cover English and some Nepali phrases only; new scams may be missed and legitimate messages may be flagged (for example, a genuine bank OTP message containing the word "OTP"). Low risk does not prove safety. AI answers can be wrong. Guidance is general educational information; urgent financial or account incidents should be reported to the relevant provider and official authority.
