/* Scanner page interactions and result display. */
document.addEventListener("DOMContentLoaded", function () {
  const form = document.getElementById("scanForm");
  if (!form) return;

  const tabs = document.querySelectorAll(".scanner-tab");
  const input = document.getElementById("scanInput");
  const title = document.getElementById("inputTitle");
  const help = document.getElementById("inputHelp");
  const label = document.getElementById("contentLabel");
  const hint = document.getElementById("inputHint");
  const icon = document.getElementById("inputIcon");
  const button = document.getElementById("scanButton");
  const clearButton = document.getElementById("clearButton");
  const resultSection = document.getElementById("resultSection");
  let currentType = "url";
  let latestScan = null;

  function setType(type) {
    currentType = type;
    tabs.forEach(tab => {
      const active = tab.dataset.type === type;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", String(active));
    });

    if (type === "url") {
      title.textContent = "Scan a website URL";
      help.textContent = "Paste the full link you want PhishLens to examine.";
      label.textContent = "WEBSITE URL";
      hint.innerHTML = "<span>ⓘ</span> Include https:// or http:// when possible.";
      icon.textContent = "↗";
      input.type = "url";
      input.placeholder = "https://example.com/login";
      input.rows = 1;
      input.classList.remove("text-area");
      input.classList.add("text-input");
      button.querySelector(".button-text").textContent = "Analyse URL";
      document.getElementById("checksList").innerHTML =
        "<li><span>✓</span> Suspicious words and URL patterns</li><li><span>✓</span> Unusual domain structure</li><li><span>✓</span> IP address and special characters</li><li><span>✓</span> Possible brand impersonation patterns</li>";
    } else {
      title.textContent = "Scan a text message";
      help.textContent = "Paste the SMS or message you want PhishLens to examine.";
      label.textContent = "MESSAGE CONTENT";
      hint.innerHTML = "<span>ⓘ</span> Do not include real passwords, OTPs or private details.";
      icon.textContent = "▤";
      input.type = "text";
      input.placeholder = "Paste the suspicious message here...";
      input.rows = 7;
      input.classList.remove("text-input");
      input.classList.add("text-area");
      button.querySelector(".button-text").textContent = "Analyse message";
      document.getElementById("checksList").innerHTML =
        "<li><span>✓</span> Prize claims and suspicious offers</li><li><span>✓</span> Urgent or pressuring language</li><li><span>✓</span> Requests for money or sensitive details</li><li><span>✓</span> Links and suspicious calls to action</li>";
    }
    input.value = "";
    resultSection.classList.add("hidden");
  }

  tabs.forEach(tab => tab.addEventListener("click", () => setType(tab.dataset.type)));

  const requestedType = new URLSearchParams(window.location.search).get("type");
  if (requestedType === "message") setType("message");

  clearButton.addEventListener("click", function () {
    input.value = "";
    input.focus();
    resultSection.classList.add("hidden");
  });

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    const content = input.value.trim();

    if (!content) {
      PhishLens.showToast(currentType === "url" ? "Please enter a URL to scan." : "Please paste a message to scan.");
      input.focus();
      return;
    }

    if (currentType === "url") {
      try {
        const parsed = new URL(content);
        if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Invalid protocol");
      } catch (error) {
        PhishLens.showToast("Enter a valid URL beginning with http:// or https://.");
        input.focus();
        return;
      }
    } else if (content.length < 8) {
      PhishLens.showToast("Please enter a little more message text to analyse.");
      input.focus();
      return;
    }

    button.disabled = true;
    button.classList.add("loading");
    button.querySelector(".button-text").textContent = "Analysing...";
    resultSection.classList.add("hidden");

    try {
      const scan = await PhishLens.requestScan(currentType, content);
      latestScan = scan;
      window.dispatchEvent(new Event("phishlens:history-updated"));
      showResult(scan);
      resultSection.classList.remove("hidden");
      resultSection.scrollIntoView({ behavior: "smooth", block: "start" });
      PhishLens.showToast("Analysis complete. Your result was saved to scan history.");
    } catch (error) {
      console.error(error);
      PhishLens.showToast("The scan could not be completed. Please try again.");
    } finally {
      button.disabled = false;
      button.classList.remove("loading");
      button.querySelector(".button-text").textContent = currentType === "url" ? "Analyse URL" : "Analyse message";
    }
  });

  function showResult(scan) {
    const level = PhishLens.getRiskLevel(scan.score);
    const ring = document.getElementById("scoreRing");
    ring.className = "score-ring " + level;
    ring.style.setProperty("--score-angle", (scan.score * 3.6) + "deg");
    document.getElementById("scoreValue").textContent = scan.score;
    document.getElementById("riskPill").textContent = level.charAt(0).toUpperCase() + level.slice(1) + " risk";
    document.getElementById("riskPill").className = "risk-pill " + level;
    document.getElementById("resultVerdict").textContent =
      level === "high" ? "High risk detected" : level === "medium" ? "Review with caution" : "Low risk indicators";
    document.getElementById("resultSummary").textContent = scan.summary;
    document.getElementById("resultTime").textContent = PhishLens.formatDate(scan.createdAt);
    document.getElementById("findingsCount").textContent = `${scan.findings.length} finding${scan.findings.length === 1 ? "" : "s"}`;

    const findingsList = document.getElementById("findingsList");
    if (!scan.findings.length) {
      findingsList.innerHTML = '<div class="no-findings">✓ No common warning patterns were identified by the current checks.</div>';
    } else {
      findingsList.innerHTML = scan.findings.map(item => `
        <div class="finding-item">
          <span class="finding-symbol">!</span>
          <div><strong>${PhishLens.escapeHTML(item.title || item.pattern || "Suspicious pattern")}</strong>
          <p>${PhishLens.escapeHTML(item.description || item.explanation || "")}</p></div>
          <span class="finding-points">+${Number(item.points || 0)}</span>
        </div>`).join("");
    }
    document.getElementById("recommendationText").textContent = scan.recommendation;
    document.getElementById("downloadCurrentReport").onclick = () => PhishLens.downloadReport(latestScan);
  }

  document.getElementById("newScanButton").addEventListener("click", function () {
    input.value = "";
    resultSection.classList.add("hidden");
    input.focus();
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
});