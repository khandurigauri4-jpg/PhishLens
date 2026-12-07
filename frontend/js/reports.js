/* List saved scans and create downloadable standalone reports. */
document.addEventListener("DOMContentLoaded", function () {
  const list = document.getElementById("reportList");
  if (!list) return;

  async function renderReports() {
    try {
      const scans = await PhishLens.getHistory();
      if (!scans.length) {
        list.innerHTML = `<div class="empty-state"><span>▤</span><h3>No reports yet</h3><p>Complete a URL or message scan to create your first report.</p><a class="button button-primary" href="scanner.html">Start scanning</a></div>`;
        return;
      }

      list.innerHTML = scans.map(scan => {
        const level = PhishLens.getRiskLevel(Number(scan.score));
        const shortContent = String(scan.content || "").slice(0, 75);
        return `<article class="report-item">
          <div class="report-file-icon">▤</div>
          <div class="report-item-copy">
            <strong>${PhishLens.escapeHTML(shortContent)}${String(scan.content || "").length > 75 ? "…" : ""}</strong>
            <small>${scan.type === "url" ? "URL scan" : "Message scan"} · ${Number(scan.score)}/100 · ${level} risk · ${PhishLens.formatDate(scan.createdAt)}</small>
          </div>
          <button class="report-download" type="button" data-id="${PhishLens.escapeHTML(scan.id)}">Download ↓</button>
        </article>`;
      }).join("");

      list.querySelectorAll(".report-download").forEach(button => {
        button.addEventListener("click", function () {
          const scan = scans.find(item => item.id === button.dataset.id);
          PhishLens.downloadReport(scan);
        });
      });
    } catch (error) {
      list.innerHTML = '<div class="empty-state"><h3>Reports unavailable</h3><p>Start the PhishLens backend and refresh this page.</p></div>';
      console.error(error);
    }
  }

  renderReports();
  window.addEventListener("phishlens:history-updated", renderReports);
});
