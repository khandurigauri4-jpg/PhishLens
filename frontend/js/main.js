/* Shared PhishLens helpers and API connection. */
(function () {
  const API_BASE = "http://localhost:5001/api";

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

  function showToast(message) {
    const region = document.querySelector(".toast-region");
    if (!region) return;
    const toast = document.createElement("div");
    toast.className = "toast";
    toast.textContent = message;
    region.appendChild(toast);
    window.setTimeout(() => toast.remove(), 3200);
  }

  async function apiRequest(endpoint, options = {}) {
    const response = await fetch(`${API_BASE}${endpoint}`, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    });

    let data;
    try { data = await response.json(); }
    catch (_) { data = {}; }

    if (!response.ok) {
      throw new Error(data.error || "The server could not complete the request.");
    }
    return data;
  }

  async function getHistory() {
    const data = await apiRequest("/scans?limit=500");
    return data.scans || [];
  }

  async function saveScan(scan) {
    // Scans are saved by the API at the same time they are analysed.
    window.dispatchEvent(new Event("phishlens:history-updated"));
    return scan;
  }

  async function clearHistory() {
    throw new Error("Scan history is retained for audit purposes and cannot be cleared from this interface.");
  }

  function downloadReport(scan) {
    if (!scan) {
      showToast("There is no scan result to download yet.");
      return;
    }

    const level = getRiskLevel(Number(scan.score) || 0);
    const findings = Array.isArray(scan.findings) ? scan.findings : [];
    const findingsHTML = findings.length
      ? findings.map(item => `<li><strong>${escapeHTML(item.title || "Finding")}</strong> — ${escapeHTML(item.description || "")} <span>${Number(item.points || 0)} pts</span></li>`).join("")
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
<footer>PhishLens uses explainable pattern-based checks. This assessment does not guarantee that content is safe or malicious.</footer>
<p class="no-print"><button onclick="window.print()">Print / Save as PDF</button></p>
</body></html>`;

    const blob = new Blob([reportHTML], { type: "text/html;charset=utf-8" });
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = `PhishLens-Report-${String(scan.id || "scan").replace(/[^a-zA-Z0-9_-]/g, "")}.html`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
    showToast("Your scan report has been downloaded.");
  }

  async function requestScan(type, content) {
    return apiRequest("/scans", {
      method: "POST",
      body: JSON.stringify({ type, content })
    });
  }

  async function getAnalytics() {
    return apiRequest("/analytics");
  }

  async function checkApi() {
    return apiRequest("/health");
  }

  window.PhishLens = {
    escapeHTML,
    getRiskLevel,
    formatDate,
    showToast,
    downloadReport,
    requestScan,
    getHistory,
    saveScan,
    clearHistory,
    getAnalytics,
    checkApi,
    API_BASE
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
