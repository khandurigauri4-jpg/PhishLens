/* Threat analytics are loaded from the PostgreSQL-backed API. */
document.addEventListener("DOMContentLoaded", function () {
  const recentBody = document.getElementById("recentScans");
  if (!recentBody) return;

  async function renderDashboard() {
    try {
      const [scans, analytics] = await Promise.all([
        PhishLens.getHistory(),
        PhishLens.getAnalytics()
      ]);

      const totals = analytics.totals || {};
      const urls = Number(totals.url_scans || 0);
      const messages = Number(totals.message_scans || 0);
      const low = Number(totals.low_risk || 0);
      const medium = Number(totals.medium_risk || 0);
      const high = Number(totals.high_risk || 0);
      const total = Number(totals.total_scans || 0);

      document.getElementById("totalScans").textContent = total;
      document.getElementById("urlScans").textContent = urls;
      document.getElementById("messageScans").textContent = messages;
      document.getElementById("highRiskScans").textContent = high;
      document.getElementById("donutTotal").textContent = total;
      document.getElementById("lowCount").textContent = low;
      document.getElementById("mediumCount").textContent = medium;
      document.getElementById("highCount").textContent = high;

      const lowPercent = total ? low / total * 100 : 0;
      const mediumPercent = total ? medium / total * 100 : 0;
      const highPercent = total ? high / total * 100 : 0;
      document.getElementById("riskDonut").style.background =
        `conic-gradient(var(--green) 0 ${lowPercent}%, var(--yellow) ${lowPercent}% ${lowPercent + mediumPercent}%, var(--red) ${lowPercent + mediumPercent}% 100%)`;

      const max = Math.max(urls, messages, 1);
      document.getElementById("urlBar").style.width = (urls / max * 100) + "%";
      document.getElementById("messageBar").style.width = (messages / max * 100) + "%";
      document.getElementById("urlBarCount").textContent = urls;
      document.getElementById("messageBarCount").textContent = messages;

      if (!scans.length) {
        recentBody.innerHTML = '<tr><td colspan="5" class="empty-cell">No scans yet. Start by analysing a URL or message.</td></tr>';
        return;
      }

      recentBody.innerHTML = scans.slice(0, 6).map(scan => {
        const level = PhishLens.getRiskLevel(Number(scan.score));
        return `<tr>
          <td><div class="table-content" title="${PhishLens.escapeHTML(scan.content)}">${PhishLens.escapeHTML(scan.content)}</div></td>
          <td><span class="type-tag">${scan.type === "url" ? "URL" : "MESSAGE"}</span></td>
          <td><span class="score-tag ${level}">${Number(scan.score)}/100</span></td>
          <td>${PhishLens.formatDate(scan.createdAt)}</td>
          <td><a class="table-action" href="reports.html">Report →</a></td>
        </tr>`;
      }).join("");
    } catch (error) {
      recentBody.innerHTML = `<tr><td colspan="5" class="empty-cell">Could not load analytics. Start the PhishLens backend and refresh.</td></tr>`;
      console.error(error);
    }
  }

  renderDashboard();
  window.addEventListener("phishlens:history-updated", renderDashboard);
});
