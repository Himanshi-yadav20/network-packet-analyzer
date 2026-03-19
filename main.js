let reportFile = null;

const steps = [
  "Checking HTTPS & SSL certificate...",
  "Scanning open ports...",
  "Analyzing security headers...",
  "Checking server info disclosure...",
  "Testing XSS indicators...",
  "Testing SQL injection indicators...",
  "Generating report..."
];

const icons = {
  "HTTPS Enabled": "fa-lock",
  "SSL Certificate": "fa-certificate",
  "Open Ports": "fa-network-wired",
  "Security Headers": "fa-shield",
  "Server Info Disclosure": "fa-server",
  "XSS Indicators": "fa-code",
  "SQL Injection Indicators": "fa-database"
};

async function startScan() {
  const url = document.getElementById("urlInput").value.trim();
  if (!url) {
    alert("Please enter a URL to scan.");
    return;
  }

  const btn = document.getElementById("scanBtn");
  btn.disabled = true;
  btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Scanning...';

  const resultsSection = document.getElementById("resultsSection");
  const loadingWrap = document.getElementById("loadingWrap");
  const summaryCard = document.getElementById("summaryCard");
  const resultsGrid = document.getElementById("resultsGrid");

  resultsSection.style.display = "block";
  loadingWrap.style.display = "block";
  summaryCard.style.display = "none";
  resultsGrid.innerHTML = "";
  document.getElementById("loadingSteps").innerHTML = "";

  resultsSection.scrollIntoView({ behavior: "smooth" });

  // Animate loading steps
  steps.forEach((step, i) => {
    setTimeout(() => {
      const el = document.createElement("div");
      el.className = "loading-step";
      el.style.animationDelay = "0s";
      el.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> ${step}`;
      document.getElementById("loadingSteps").appendChild(el);

      setTimeout(() => {
        el.classList.add("done");
        el.querySelector("i").className = "fa-solid fa-circle-check";
      }, 800);
    }, i * 600);
  });

  try {
    const res = await fetch("/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    const data = await res.json();

    setTimeout(() => {
      loadingWrap.style.display = "none";
      renderResults(data);
    }, steps.length * 600 + 800);

  } catch (err) {
    loadingWrap.style.display = "none";
    resultsGrid.innerHTML = `<div style="color:var(--red);font-family:var(--font-mono);padding:20px">
      <i class="fa-solid fa-circle-exclamation"></i> Error: ${err.message}. Make sure the Flask server is running.
    </div>`;
  }

  btn.disabled = false;
  btn.innerHTML = '<i class="fa-solid fa-magnifying-glass"></i> Scan Now';
}

function renderResults(data) {
  const { summary, results, report_file } = data;
  reportFile = report_file;

  // Summary
  const summaryCard = document.getElementById("summaryCard");
  summaryCard.style.display = "flex";

  const gradeEl = document.getElementById("gradeLetter");
  gradeEl.textContent = summary.grade;
  gradeEl.className = `grade-letter grade-${summary.grade}`;

  document.getElementById("summaryUrl").textContent = summary.url;
  document.getElementById("summaryTime").textContent = `Scanned at ${summary.scanned_at} · ${summary.total_checks} checks performed`;

  document.getElementById("summaryStats").innerHTML = `
    <span class="stat-pill stat-pass"><i class="fa-solid fa-check"></i> ${summary.passed} Passed</span>
    <span class="stat-pill stat-fail"><i class="fa-solid fa-xmark"></i> ${summary.failed} Failed</span>
    <span class="stat-pill stat-warn"><i class="fa-solid fa-triangle-exclamation"></i> ${summary.warnings} Warnings</span>
    <span class="stat-pill" style="background:var(--bg3);color:var(--muted);border-color:var(--border)">
      Risk Score: ${summary.risk_score}
    </span>
  `;

  document.getElementById("downloadBtn").onclick = () => {
    window.open(`/download/${reportFile}`, "_blank");
  };

  // Result cards
  const grid = document.getElementById("resultsGrid");
  grid.innerHTML = "";

  results.forEach(r => {
    const statusClass = r.status.toLowerCase();
    const iconClass = icons[r.check] || "fa-shield";

    let extras = "";

    // Open ports extras
    if (r.open_ports && r.open_ports.length > 0) {
      extras += `<div class="ports-list">`;
      r.open_ports.forEach(p => {
        extras += `<span class="port-chip ${p.risky ? 'risky' : ''}">${p.port}/${p.service}</span>`;
      });
      extras += `</div>`;
    }

    // Missing headers extras
    if (r.missing && r.missing.length > 0) {
      extras += `<div class="missing-headers">`;
      r.missing.slice(0, 4).forEach(h => {
        extras += `<div class="header-item"><i class="fa-solid fa-xmark" style="color:var(--red);margin-right:5px"></i>${h.header}</div>`;
      });
      if (r.missing.length > 4) {
        extras += `<div class="header-item" style="color:var(--muted)">+${r.missing.length - 4} more missing...</div>`;
      }
      extras += `</div>`;
    }

    const card = document.createElement("div");
    card.className = `result-card ${statusClass}`;
    card.innerHTML = `
      <div class="result-header">
        <div class="result-name">
          <i class="fa-solid ${iconClass}" style="color:var(--accent);font-size:.9rem"></i>
          ${r.check}
        </div>
        <span class="result-badge badge-${r.status}">${r.status}</span>
      </div>
      <div class="severity-tag">Severity: ${r.severity}</div>
      <div class="result-detail">${r.detail}</div>
      ${extras}
    `;
    grid.appendChild(card);
  });
}

// Allow Enter key to trigger scan
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("urlInput").addEventListener("keydown", e => {
    if (e.key === "Enter") startScan();
  });
});
