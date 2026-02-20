function loadLogs() {
    fetch("/logs")
        .then(res => res.json())
        .then(data => {
            const table = document.getElementById("logTable");
            table.innerHTML = "";

            data.forEach(log => {
                const row = `
                    <tr>
                        <td>${log.user}</td>
                        <td>${log.login_time}</td>
                        <td>${log.location}</td>
                        <td>${log.device}</td>
                        <td>${log.file_access_count}</td>
                        <td>${log.failed_logins}</td>
                    </tr>
                `;
                table.innerHTML += row;
            });
        });
}

loadLogs();
setInterval(loadLogs, 5000); // REAL-TIME refresh