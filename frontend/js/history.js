/* Search and filter scan history retrieved from PostgreSQL. */
document.addEventListener("DOMContentLoaded", function () {
  const rows = document.getElementById("historyRows");
  if (!rows) return;

  const search = document.getElementById("historySearch");
  const typeFilter = document.getElementById("typeFilter");
  const riskFilter = document.getElementById("riskFilter");
  let allScans = [];

  async function renderHistory() {
    try {
      allScans = await PhishLens.getHistory();
      const searchTerm = search.value.trim().toLowerCase();
      const type = typeFilter.value;
      const risk = riskFilter.value;

      const filtered = allScans.filter(scan => {
        const matchesText = String(scan.content || "").toLowerCase().includes(searchTerm);
        const matchesType = type === "all" || scan.type === type;
        const matchesRisk = risk === "all" || PhishLens.getRiskLevel(Number(scan.score)) === risk;
        return matchesText && matchesType && matchesRisk;
      });

      document.getElementById("historyCount").textContent =
        `${filtered.length} of ${allScans.length} scan${allScans.length === 1 ? "" : "s"}`;

      if (!filtered.length) {
        rows.innerHTML = `<tr><td colspan="5" class="empty-cell">${allScans.length ? "No scans match these filters." : "Your scan history will appear here."}</td></tr>`;
        return;
      }

      rows.innerHTML = filtered.map(scan => {
        const level = PhishLens.getRiskLevel(Number(scan.score));
        return `<tr>
          <td><div class="table-content" title="${PhishLens.escapeHTML(scan.content)}">${PhishLens.escapeHTML(scan.content)}</div></td>
          <td><span class="type-tag">${scan.type === "url" ? "URL" : "MESSAGE"}</span></td>
          <td><span class="score-tag ${level}">${Number(scan.score)}/100 · ${level}</span></td>
          <td>${PhishLens.formatDate(scan.createdAt)}</td>
          <td><button class="table-action download-row" data-id="${PhishLens.escapeHTML(scan.id)}" type="button">Download ↓</button></td>
        </tr>`;
      }).join("");

      rows.querySelectorAll(".download-row").forEach(button => {
        button.addEventListener("click", function () {
          const scan = allScans.find(item => item.id === button.dataset.id);
          PhishLens.downloadReport(scan);
        });
      });
    } catch (error) {
      rows.innerHTML = '<tr><td colspan="5" class="empty-cell">Could not load history. Start the PhishLens backend and refresh.</td></tr>';
      console.error(error);
    }
  }

  [search, typeFilter, riskFilter].forEach(control => {
    control.addEventListener("input", renderHistory);
    control.addEventListener("change", renderHistory);
  });

  renderHistory();
  window.addEventListener("phishlens:history-updated", renderHistory);
});
