/* CyberSafe Nepal – main page logic (analyser + incident guidance). */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const SAMPLES = {
    kyc: "eSewa: Dear customer, your KYC has expired. Verify within 24 hours at http://esewa-kyc-update.xyz or your wallet will be blocked. Do not ignore.",
    prize: "Congratulations! You have won Rs 5,00,000 in the Ncell lucky draw. Pay the processing fee of Rs 2,000 now to claim your prize.",
    job: "Work from home and earn Rs 3,000 daily! No experience needed. Pay registration fee today and download our app: bit.ly/earn-np",
    nepali: "बधाई छ! तपाईंले चिट्ठा जित्नुभयो। इनाम लिन तुरुन्त शुल्क भुक्तानी गर्नुहोस् र ओटीपी पठाउनुहोस्।",
    safe: "Hi! Class is cancelled today. The assignment deadline has moved to Friday. See you next week."
  };

  const NEXT_STEPS = {
    High: [
      "Do not reply, click any link, call the number, or share any code.",
      "Contact the organisation yourself using its official app, website or hotline.",
      "If you already shared details or paid, use “Get step-by-step help” below right away."
    ],
    Medium: [
      "Don't act on the message yet.",
      "Check it through the organisation's official app, website or hotline.",
      "Never share OTPs, PINs or passwords, even if the message looks real."
    ],
    Low: [
      "Few warning signs were found, but that does not prove the message is safe.",
      "If it asks for money, codes or personal details, verify it through official channels first."
    ]
  };

  // ------------------------------------------------------------ helpers
  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  // Wrap every piece of evidence in <mark>, safely (text is escaped first).
  function highlight(message, indicators) {
    const lower = message.toLowerCase();
    const ranges = [];
    indicators.forEach((ind) => {
      (ind.evidence || []).forEach((ev) => {
        const needle = String(ev).toLowerCase();
        if (!needle) return;
        let from = 0, idx;
        while ((idx = lower.indexOf(needle, from)) !== -1) {
          ranges.push([idx, idx + needle.length, ind.label]);
          from = idx + needle.length;
        }
      });
    });
    ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);

    let html = "", pos = 0;
    ranges.forEach(([start, end, label]) => {
      if (start < pos) return; // skip overlaps
      html += escapeHtml(message.slice(pos, start));
      html += `<mark title="${escapeHtml(label)}">${escapeHtml(message.slice(start, end))}</mark>`;
      pos = end;
    });
    html += escapeHtml(message.slice(pos));
    return html;
  }

  function show(el, visible) { el.hidden = !visible; }

  // ------------------------------------------------------------ analyser
  const form = $("analyseForm");
  const input = $("messageInput");
  const btn = $("analyseBtn");
  const errorBox = $("formError");

  function updateCount() {
    $("charCount").textContent = `${input.value.length.toLocaleString()} / 5,000`;
  }
  input.addEventListener("input", updateCount);

  $("clearBtn").addEventListener("click", () => {
    input.value = "";
    updateCount();
    show($("resultBody"), false);
    show($("resultEmpty"), true);
    show(errorBox, false);
    input.focus();
  });

  document.querySelectorAll("[data-sample]").forEach((chip) => {
    chip.addEventListener("click", () => {
      input.value = SAMPLES[chip.dataset.sample];
      updateCount();
      form.requestSubmit();
    });
  });

  function renderResult(message, data) {
    const risk = data.risk;
    const riskEl = $("riskLevel");
    riskEl.textContent = `${risk} risk`;
    riskEl.className = `risk risk-${risk.toLowerCase()}`;
    $("scoreValue").textContent = data.score;

    const pct = Math.min(100, Math.round((data.score / 10) * 100));
    const fill = $("meterFill");
    fill.style.width = `${Math.max(pct, 4)}%`;
    fill.className = `meter-fill meter-${risk.toLowerCase()}`;

    $("resultSummary").textContent = data.summary;
    $("highlighted").innerHTML = highlight(message, data.indicators);

    const list = $("indicatorList");
    list.innerHTML = "";
    if (!data.indicators.length) {
      list.innerHTML = '<li class="indicator indicator-none">No warning signs from our rule set were found.</li>';
    }
    data.indicators.forEach((ind) => {
      const li = document.createElement("li");
      li.className = `indicator sev-${Math.min(3, ind.points)}`;
      const evidence = (ind.evidence || []).slice(0, 3)
        .map((e) => `<code>${escapeHtml(e)}</code>`).join(" ");
      li.innerHTML = `
        <div class="indicator-head">
          <strong>${escapeHtml(ind.label)}</strong>
          <span class="pts">+${ind.points}</span>
        </div>
        <p>${escapeHtml(ind.explanation)}</p>
        ${evidence ? `<p class="evidence">Found: ${evidence}</p>` : ""}`;
      list.appendChild(li);
    });
    $("indicatorsTitle").textContent = data.indicators.length
      ? `Warning signs found (${data.indicators.length})` : "Warning signs found";

    $("nextSteps").innerHTML = `<h3 class="sub-title">What to do next</h3><ul>${
      NEXT_STEPS[risk].map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ul>`;
    $("nextSteps").className = `next-steps next-${risk.toLowerCase()}`;
    $("disclaimer").textContent = data.disclaimer;

    show($("resultEmpty"), false);
    show($("resultBody"), true);
    if (window.innerWidth < 900) $("result").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const message = input.value.trim();
    show(errorBox, false);
    if (!message) {
      errorBox.textContent = "Please paste a message to check.";
      show(errorBox, true);
      input.focus();
      return;
    }
    btn.disabled = true;
    btn.textContent = "Checking…";
    try {
      const res = await fetch("/api/analyse", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Something went wrong.");
      renderResult(message, data);
      if (window.CyberSafeChat) window.CyberSafeChat.setLastAnalysis(data);
    } catch (err) {
      errorBox.textContent = err.message || "Could not reach the server. Please try again.";
      show(errorBox, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Check message";
    }
  });

  // ------------------------------------------------------------ incident guidance
  const ICONS = {
    clicked_link: "🔗", shared_otp: "🔢", lost_money: "💸", account_hacked: "🔓",
    fake_job: "💼", shopping_scam: "🛒", remote_access: "📱"
  };
  const grid = $("incidentGrid");
  const panel = $("guidancePanel");
  let currentIncident = null;

  async function loadIncidents() {
    try {
      const res = await fetch("/api/incidents");
      const items = await res.json();
      grid.innerHTML = "";
      items.forEach((item) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "incident";
        b.setAttribute("role", "listitem");
        b.dataset.id = item.id;
        b.innerHTML = `<span class="incident-icon" aria-hidden="true">${ICONS[item.id] || "⚠️"}</span>
                       <span>${escapeHtml(item.title)}</span>`;
        b.addEventListener("click", () => openGuidance(item.id, b));
        grid.appendChild(b);
      });
    } catch (e) {
      grid.innerHTML = '<p class="form-error">Could not load guidance. Please refresh the page.</p>';
    }
  }

  async function openGuidance(id, button) {
    grid.querySelectorAll(".incident").forEach((b) => b.classList.toggle("active", b === button));
    const res = await fetch("/api/guidance", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ incident: id })
    });
    const g = await res.json();
    if (!res.ok) return;
    currentIncident = g;
    $("guidanceTitle").textContent = g.title;
    $("guidanceDesc").textContent = g.description;
    $("guidanceUrgent").innerHTML = `<strong>Act now:</strong> ${escapeHtml(g.urgent)}`;
    $("guidanceSteps").innerHTML = g.steps.map((s) => `<li>${escapeHtml(s)}</li>`).join("");
    show(panel, true);
    panel.focus({ preventScroll: true });
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  $("guidanceClose").addEventListener("click", () => {
    show(panel, false);
    grid.querySelectorAll(".incident").forEach((b) => b.classList.remove("active"));
  });
  $("printGuidance").addEventListener("click", () => window.print());
  $("askGuidance").addEventListener("click", () => {
    if (currentIncident && window.CyberSafeChat) {
      window.CyberSafeChat.open(`${currentIncident.title}. What should I do first?`);
    }
  });

  // ------------------------------------------------------------ chat buttons
  document.querySelectorAll("[data-open-chat]").forEach((b) => {
    b.addEventListener("click", () => {
      if (window.CyberSafeChat) window.CyberSafeChat.open(b.dataset.openChat || "");
    });
  });

  $("year").textContent = new Date().getFullYear();
  updateCount();
  loadIncidents();
})();
