/* Shared PhishLens browser helpers and local preview storage. */
(function () {
  const STORAGE_KEY = "phishlens_scans";
  const API_BASE = ""; // Set to "http://localhost:5000/api" when the Express API is ready.

  function getHistory() {
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY)) || [];
    } catch (error) {
      console.error("Could not read local scan history:", error);
      return [];
    }
  }

  function saveHistory(scans) {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(scans));
    window.dispatchEvent(new Event("phishlens:history-updated"));
  }

  function saveScan(scan) {
    const history = getHistory();
    history.unshift(scan);
    saveHistory(history.slice(0, 500));
  }

  function clearHistory() {
    localStorage.removeItem(STORAGE_KEY);
    window.dispatchEvent(new Event("phishlens:history-updated"));
  }

  function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, function (character) {
      return {
        "&": "&amp;", "<": "&lt;", ">": "&gt;",
        '"': "&quot;", "'": "&#039;"
      }[character];
    });
  }

  function getRiskLevel(score) {
    if (score >= 60) return "high";
    if (score >= 30) return "medium";
    return "low";
  }

  function formatDate(dateValue) {
    const date = new Date(dateValue);
    if (Number.isNaN(date.getTime())) return "Unknown date";
    return date.toLocaleString([], {
      day: "2-digit", month: "short", year: "numeric",
      hour: "2-digit", minute: "2-digit"
    });
  }

  function makeId() {
    return "scan-" + Date.now() + "-" + Math.random().toString(16).slice(2, 7);
  }

  function showToast(message) {
    const region = document.querySelector(".toast-region");
    if (!region) return;
    const toast = document.createElement("div");
    toast.className = "toast";
    toast.textContent = message;
    region.appendChild(toast);
    window.setTimeout(() => toast.remove(), 3200);
  }

  function downloadReport(scan) {
    if (!scan) {
      showToast("There is no scan result to download yet.");
      return;
    }

    const level = getRiskLevel(Number(scan.score) || 0);
    const findings = Array.isArray(scan.findings) ? scan.findings : [];
    const findingsHTML = findings.length
      ? findings.map(item => `<li><strong>${escapeHTML(item.title || item.pattern || "Finding")}</strong> — ${escapeHTML(item.description || item.explanation || "")} <span>${Number(item.points || 0)} pts</span></li>`).join("")
      : "<li>No suspicious patterns were identified by the current checks.</li>";

    const reportHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PhishLens Scan Report</title>
<style>
body{font:15px Arial,sans-serif;color:#18263a;max-width:850px;margin:40px auto;padding:0 22px;line-height:1.6}
header{border-bottom:3px solid #1677ff;padding-bottom:16px}h1{color:#1266cf;margin-bottom:4px}
.muted{color:#64748b}.score{font-size:38px;font-weight:bold;color:${level === "high" ? "#d43f5b" : level === "medium" ? "#b77b13" : "#15966d"}}
.card{border:1px solid #d8e2ef;border-radius:10px;padding:18px;margin:18px 0}
li{margin:10px 0}li span{color:#64748b;font-size:12px}
footer{border-top:1px solid #d8e2ef;margin-top:35px;padding-top:15px;color:#64748b;font-size:12px}
@media print{body{margin:15mm auto}.no-print{display:none}}
</style></head><body>
<header><h1>◈ PhishLens</h1><div class="muted">Explainable Digital Threat Detection System</div></header>
<h2>Scan report</h2>
<p class="muted">Generated: ${escapeHTML(new Date().toLocaleString())}</p>
<div class="card"><div><strong>Scan type:</strong> ${escapeHTML((scan.type || "url").toUpperCase())}</div>
<div><strong>Submitted content:</strong><br>${escapeHTML(scan.content || "")}</div>
<p class="score">${Number(scan.score) || 0}/100</p><strong>Risk level: ${level.toUpperCase()}</strong>
<p>${escapeHTML(scan.summary || "Review the findings below.")}</p></div>
<h3>Detected patterns and explanations</h3><ul>${findingsHTML}</ul>
<div class="card"><strong>Recommended action</strong><p>${escapeHTML(scan.recommendation || "Use caution and verify the content through an official channel.")}</p></div>
<footer>PhishLens uses pattern-based checks to highlight potential warning signs. This assessment does not guarantee that content is safe or malicious.</footer>
<p class="no-print"><button onclick="window.print()">Print / Save as PDF</button></p>
</body></html>`;

    const blob = new Blob([reportHTML], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `PhishLens-Report-${String(scan.id || "scan").replace(/[^a-zA-Z0-9_-]/g, "")}.html`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    showToast("Your scan report has been downloaded.");
  }

  async function requestScan(type, content) {
    if (API_BASE) {
      try {
        const response = await fetch(`${API_BASE}/scans`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type, content })
        });
        if (!response.ok) throw new Error("The scan service returned an error.");
        const data = await response.json();
        return normalizeScanResponse(data, type, content);
      } catch (error) {
        console.warn("Backend scan unavailable. Using local preview checks.", error);
      }
    }
    return runPreviewScan(type, content);
  }

  function normalizeScanResponse(data, type, content) {
    const score = Math.max(0, Math.min(100, Number(data.score ?? data.riskScore ?? 0)));
    return {
      id: data.id || makeId(),
      type: data.type || type,
      content: data.content || content,
      score,
      level: getRiskLevel(score),
      findings: data.findings || data.explanations || [],
      summary: data.summary || "The submitted content has been analysed.",
      recommendation: data.recommendation || "Review the findings before interacting with this content.",
      createdAt: data.createdAt || data.created_at || new Date().toISOString()
    };
  }

  /* Temporary browser preview checks. The server-side C/C++ and JS engine will be authoritative after API integration. */
  function runPreviewScan(type, content) {
    const text = content.toLowerCase();
    const findings = [];

    function add(condition, title, description, points) {
      if (condition) findings.push({ title, description, points });
    }

    if (type === "url") {
      let parsed;
      try { parsed = new URL(content); } catch (error) { parsed = null; }

      add(/login|verify|account|secure|update|reward|claim|bank|wallet|confirm/.test(text),
        "Suspicious URL keywords", "The address contains words commonly used in deceptive sign-in or account-warning links.", 10);
      add(content.length > 75, "Unusually long URL", "Long addresses can hide confusing paths or extra parameters. Length alone does not prove a threat.", 10);
      add(parsed && /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname), "IP address used as host", "The link uses a numeric IP address instead of a typical registered domain name.", 15);
      add(parsed && parsed.username, "Credentials embedded in URL", "The address includes user-information fields before the host, which can be used to mislead visitors.", 20);
      add((text.match(/-/g) || []).length >= 3, "Several hyphens in address", "The domain contains several hyphens. Check that it is the official domain you intended to visit.", 8);
      add(parsed && parsed.hostname.split(".").length >= 5, "Many domain levels", "The host has several dot-separated parts. Review the actual registered domain carefully.", 10);
      add(parsed && !["http:", "https:"].includes(parsed.protocol), "Unexpected URL protocol", "The link does not use the usual HTTP or HTTPS web protocol.", 15);
      add(/\.xyz(?:\/|$)|\.top(?:\/|$)|\.click(?:\/|$)|\.work(?:\/|$)/.test(text),
        "Domain ending to review", "This domain ending can be used by legitimate sites too, but should be checked carefully.", 8);
      if (parsed && parsed.protocol === "http:") add(true, "Connection is not encrypted", "This link uses HTTP rather than HTTPS. Do not enter sensitive information on an unencrypted page.", 8);
    } else {
      add(/\b(win|winner|won|prize|lottery|reward|congratulations|gift card)\b/.test(text),
        "Prize or reward language", "The message uses prize or reward claims that can be used to attract people into scams.", 18);
      add(/\b(urgent|immediately|act now|limited time|expire|within 24 hours|final warning)\b/.test(text),
        "Pressure or urgency", "The message tries to rush the reader. Scammers often use urgency to discourage careful checking.", 15);
      add(/\b(otp|one.time password|password|pin|cvv|bank details|card details)\b/.test(text),
        "Sensitive information mentioned", "The message refers to credentials or financial details. Never share passwords, PINs, CVVs or OTPs with an unverified sender.", 20);
      add(/\b(send money|pay now|transfer|processing fee|registration fee|payment required|upi)\b/.test(text),
        "Payment request language", "The message appears to request or encourage a payment. Verify requests through an official channel.", 18);
      add(/https?:\/\/|www\./.test(text), "Link included in message", "The message contains a web link. Check the destination separately before opening it.", 12);
      add(/\b(account blocked|account suspended|kyc update|verify your account|account will be closed)\b/.test(text),
        "Account threat or verification claim", "The message uses an account-warning or verification claim that can be used to steal information.", 17);
      add(/\b(click here|claim now|tap the link|download now)\b/.test(text),
        "Call to action", "The message urges the reader to click, claim or download something. Confirm the sender first.", 10);
    }

    const score = Math.min(100, findings.reduce((total, item) => total + item.points, 0));
    const level = getRiskLevel(score);
    const summary = level === "high"
      ? "Several warning signs were found. Do not interact with this content until you verify it independently."
      : level === "medium"
        ? "Some warning signs were found. Check the sender or domain through an official source before proceeding."
        : findings.length
          ? "A small number of warning signs were found. Stay cautious and review the details."
          : "The current checks did not identify common warning patterns. This does not guarantee that the content is safe.";
    const recommendation = level === "high"
      ? "Avoid opening links, replying, sending money or sharing personal information. Contact the organisation using its official website or phone number."
      : level === "medium"
        ? "Pause before responding. Visit the organisation's official website directly instead of using links in the content."
        : "No strong warning pattern was detected by these checks. Still verify unexpected requests and never share confidential information.";
    return {
      id: makeId(), type, content, score, level, findings, summary,
      recommendation, createdAt: new Date().toISOString()
    };
  }

  window.PhishLens = {
    getHistory, saveHistory, saveScan, clearHistory, escapeHTML,
    getRiskLevel, formatDate, makeId, showToast, downloadReport,
    requestScan, runPreviewScan, API_BASE
  };

  document.addEventListener("DOMContentLoaded", function () {
    const year = document.querySelector("[data-year]");
    if (year) year.textContent = new Date().getFullYear();

    const menuButton = document.querySelector(".mobile-menu-button");
    const nav = document.querySelector(".main-nav");
    if (menuButton && nav) {
      menuButton.addEventListener("click", function () {
        const isOpen = nav.classList.toggle("open");
        menuButton.setAttribute("aria-expanded", String(isOpen));
      });
    }
  });
})();