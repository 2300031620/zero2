async function loadLogs() {
    const response = await fetch('/logs');
    const data = await response.json();

    const table = document.getElementById("logTable");
    table.innerHTML = "";

    let allowed = 0;
    let denied = 0;
    let anomalyCount = 0;

    data.slice().reverse().forEach(log => {

        if (log.decision === "ALLOW") allowed++;
        if (log.decision === "DENY") denied++;
        if (log.risk_score >= 70) anomalyCount++;

        let riskColor = log.risk_score >= 70 ? "text-danger fw-bold"
                      : log.risk_score >= 40 ? "text-warning fw-bold"
                      : "text-success fw-bold";

        let highlight = log.risk_score >= 70 ? "highlight-row" : "";

        let decisionBadge = log.decision === "DENY"
            ? `<span class="badge bg-danger">DENY</span>`
            : `<span class="badge bg-success">ALLOW</span>`;

        let row = `
            <tr class="${highlight}">
                <td>${log.timestamp}</td>
                <td>${log.user}</td>
                <td>${log.source_ip}</td>
                <td>${log.device}</td>
                <td>${log.action}</td>
                <td>${log.files_accessed}</td>
                <td class="${riskColor}">${log.risk_score}</td>
                <td>${decisionBadge}</td>
                <td>${log.risk_score >= 70 ? "⚠ Suspicious" : "Normal"}</td>
            </tr>
        `;

        table.innerHTML += row;
    });

    document.getElementById("totalEvents").innerText = data.length;
    document.getElementById("allowedCount").innerText = allowed;
    document.getElementById("deniedCount").innerText = denied;
    document.getElementById("anomalyCount").innerText = anomalyCount;
}

setInterval(loadLogs, 5000);
loadLogs();