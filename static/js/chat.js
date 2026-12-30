/*
 * CyberSafe Assistant – floating chat window.
 * Add to templates/index.html (just before </body>):
 *   <link rel="stylesheet" href="{{ url_for('static', filename='css/chat.css') }}">
 *   <script src="{{ url_for('static', filename='js/chat.js') }}" defer></script>
 * Nothing else needs to change.
 */
(function () {
  "use strict";

  const state = { open: false, busy: false, history: [], lastAnalysis: null };

  // Remember the latest analyser result automatically, so users can ask
  // "Explain my result". This watches responses from /api/analyse without
  // changing app.js.
  const originalFetch = window.fetch.bind(window);
  window.fetch = async function (input, init) {
    const response = await originalFetch(input, init);
    try {
      const url = typeof input === "string" ? input : input.url;
      if (url && url.includes("/api/analyse") && response.ok) {
        response.clone().json().then(function (data) {
          if (data && data.risk) {
            state.lastAnalysis = data;
            renderChips();
          }
        }).catch(function () {});
      }
    } catch (e) { /* never break the main page */ }
    return response;
  };

  // ------------------------------------------------------------ helpers
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function escapeHtml(s) {
    return s.replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  // Tiny, safe markdown: escape first, then allow **bold**, `code` and "- " lists.
  function formatReply(text) {
    const lines = escapeHtml(text).split(/\r?\n/);
    let html = "";
    let inList = false;
    lines.forEach(function (line) {
      let l = line
        .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
        .replace(/`([^`]+)`/g, "<code>$1</code>");
      const item = l.match(/^\s*(?:[-*•]|\d+\.)\s+(.*)$/);
      if (item) {
        if (!inList) { html += "<ul>"; inList = true; }
        html += "<li>" + item[1] + "</li>";
      } else {
        if (inList) { html += "</ul>"; inList = false; }
        if (l.trim()) html += "<p>" + l + "</p>";
      }
    });
    if (inList) html += "</ul>";
    return html;
  }

  // ------------------------------------------------------------ UI
  const launcher = el("button", "cs-chat-launcher");
  launcher.type = "button";
  launcher.setAttribute("aria-label", "Open CyberSafe Assistant chat");
  launcher.innerHTML = '<span class="cs-chat-launcher-icon" aria-hidden="true">💬</span><span>Ask CyberSafe AI</span>';

  const panel = el("section", "cs-chat-panel");
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-label", "CyberSafe Assistant");
  panel.hidden = true;

  const header = el("header", "cs-chat-header");
  const titleWrap = el("div");
  titleWrap.appendChild(el("strong", "cs-chat-title", "CyberSafe Assistant"));
  const modeBadge = el("span", "cs-chat-mode", "Checking…");
  titleWrap.appendChild(modeBadge);
  const closeBtn = el("button", "cs-chat-close", "×");
  closeBtn.type = "button";
  closeBtn.setAttribute("aria-label", "Close chat");
  header.append(titleWrap, closeBtn);

  const log = el("div", "cs-chat-log");
  log.setAttribute("aria-live", "polite");

  const chips = el("div", "cs-chat-chips");

  const form = el("form", "cs-chat-form");
  const input = el("textarea", "cs-chat-input");
  input.rows = 1;
  input.maxLength = 1000;
  input.placeholder = "Ask about scams, OTPs, hacked accounts…";
  input.setAttribute("aria-label", "Your question");
  const sendBtn = el("button", "cs-chat-send", "Send");
  sendBtn.type = "submit";
  form.append(input, sendBtn);

  const note = el("p", "cs-chat-note",
    "Never type real passwords, OTPs or bank details. AI answers can be wrong — verify important things through official channels.");

  panel.append(header, log, chips, form, note);
  document.body.append(launcher, panel);

  function addMessage(role, text, extraClass) {
    const bubble = el("div", "cs-chat-msg cs-chat-" + role + (extraClass ? " " + extraClass : ""));
    if (role === "bot") bubble.innerHTML = formatReply(text);
    else bubble.textContent = text;
    log.appendChild(bubble);
    log.scrollTop = log.scrollHeight;
    return bubble;
  }

  function renderChips() {
    chips.innerHTML = "";
    const options = [];
    if (state.lastAnalysis) options.push("Explain my last result");
    options.push("What is phishing?", "I shared my OTP", "Is this link safe?", "How do I report a scam in Nepal?");
    options.forEach(function (q) {
      const b = el("button", "cs-chat-chip", q);
      b.type = "button";
      b.addEventListener("click", function () { send(q); });
      chips.appendChild(b);
    });
  }

  function setOpen(open) {
    state.open = open;
    panel.hidden = !open;
    launcher.setAttribute("aria-expanded", String(open));
    launcher.classList.toggle("cs-chat-hidden", open);
    if (open) {
      if (!log.childElementCount) {
        addMessage("bot", "Namaste! 👋 I’m the **CyberSafe Assistant**. Ask me anything about staying safe online, or paste a suspicious message.");
      }
      setTimeout(function () { input.focus(); }, 50);
    } else {
      launcher.focus();
    }
  }

  async function send(text) {
    const message = (text || "").trim();
    if (!message || state.busy) return;
    state.busy = true;
    sendBtn.disabled = true;
    input.value = "";
    addMessage("user", message);
    const typing = addMessage("bot", "Typing…", "cs-chat-typing");

    try {
      const res = await originalFetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: message, history: state.history, analysis: state.lastAnalysis })
      });
      const data = await res.json();
      typing.remove();
      if (!res.ok) {
        addMessage("bot", data.error || "Something went wrong. Please try again.", "cs-chat-error");
      } else {
        addMessage("bot", data.reply);
        if (data.notice) addMessage("bot", data.notice, "cs-chat-notice");
        state.history.push({ role: "user", content: message }, { role: "assistant", content: data.reply });
        state.history = state.history.slice(-12);
      }
    } catch (e) {
      typing.remove();
      addMessage("bot", "I couldn’t reach the server. Check your connection and try again.", "cs-chat-error");
    } finally {
      state.busy = false;
      sendBtn.disabled = false;
      input.focus();
    }
  }

  // ------------------------------------------------------------ events
  launcher.addEventListener("click", function () { setOpen(true); });
  closeBtn.addEventListener("click", function () { setOpen(false); });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && state.open) setOpen(false);
  });
  form.addEventListener("submit", function (e) { e.preventDefault(); send(input.value); });
  input.addEventListener("keydown", function (e) {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(input.value); }
  });
  input.addEventListener("input", function () {
    input.style.height = "auto";
    input.style.height = Math.min(input.scrollHeight, 120) + "px";
  });

  originalFetch("/api/chat/status").then(function (r) { return r.json(); }).then(function (d) {
    const ai = d.mode === "ai";
    modeBadge.textContent = ai ? "● AI mode" : "● Offline mode";
    modeBadge.classList.add(ai ? "cs-chat-mode-ai" : "cs-chat-mode-offline");
    modeBadge.title = ai ? "Answers are generated by AI." : "Answers come from built-in guidance (no AI key set).";
  }).catch(function () { modeBadge.textContent = ""; });

  renderChips();

  // Optional: let other scripts open the chat, e.g. CyberSafeChat.open("Explain my last result")
  window.CyberSafeChat = {
    open: function (question) { setOpen(true); if (question) send(question); },
    setLastAnalysis: function (result) { state.lastAnalysis = result; renderChips(); }
  };
})();
