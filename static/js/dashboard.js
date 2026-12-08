// static/js/dashboard.js

document.addEventListener("DOMContentLoaded", function () {
  colorScoreBars();
  colorScoreCircles();
});

// ── Score colour ──────────────────────────────────────────────────────────────
function scoreColor(score) {
  if (score >= 90) return "#3fb950";
  if (score >= 75) return "#58a6ff";
  if (score >= 50) return "#e3b341";
  if (score >= 25) return "#d29922";
  return "#f85149";
}

function colorScoreBars() {
  document.querySelectorAll(".score-bar").forEach(function (bar) {
    bar.style.background = scoreColor(parseInt(bar.dataset.score, 10));
  });
}

function colorScoreCircles() {
  document.querySelectorAll(".score-circle").forEach(function (el) {
    var c = scoreColor(parseInt(el.dataset.score, 10));
    el.style.borderColor = el.style.color = c;
  });
}

// ── Scan a container via API ──────────────────────────────────────────────────
function runScan(containerName, containerId) {
  var btn = document.getElementById("scan-btn-" + containerId);
  if (btn) { btn.disabled = true; btn.textContent = "⏳ Scanning..."; }

  fetch("/api/containers/" + encodeURIComponent(containerName) + "/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" }
  })
  .then(function (r) { return r.json(); })
  .then(function (data) {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "✅ Done";
      setTimeout(function () { btn.textContent = "Scan"; }, 3000);
    }
    showToast("✅ Assessment — " + data.container + " | Score: " + data.score + "/100 | " + data.risk_level, "success");
  })
  .catch(function () {
    if (btn) { btn.disabled = false; btn.textContent = "Scan"; }
    showToast("❌ Scan request failed.", "error");
  });
}

// ── Toast notification ────────────────────────────────────────────────────────
function showToast(msg, type) {
  var old = document.getElementById("dockToast");
  if (old) old.remove();

  var t = document.createElement("div");
  t.id = "dockToast";
  t.className = "dock-toast dock-toast-" + (type || "info");
  t.textContent = msg;
  document.body.appendChild(t);

  setTimeout(function () { t.classList.add("dock-toast-show"); }, 10);
  setTimeout(function () {
    t.classList.remove("dock-toast-show");
    setTimeout(function () { t.remove(); }, 400);
  }, 5000);
}

// ── Table search / filter ─────────────────────────────────────────────────────
function filterContainers() {
  var q    = (document.getElementById("containerSearch") || { value: "" }).value.toLowerCase();
  var risk = (document.getElementById("riskFilter")      || { value: "" }).value;
  var rows = document.querySelectorAll("#containerTableBody tr");
  var vis  = 0;
  rows.forEach(function (row) {
    var show = (row.dataset.name || "").includes(q) && (!risk || row.dataset.risk === risk);
    row.style.display = show ? "" : "none";
    if (show) vis++;
  });
  var nr = document.getElementById("noResults");
  if (nr) nr.style.display = vis === 0 ? "flex" : "none";
}
