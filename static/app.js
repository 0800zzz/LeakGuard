// LeakGuard // Frontend Logic & Chart Rendering

// Todo texto que venga de un repo escaneado o del modelo pasa por acá antes de innerHTML.
const esc = (value) => String(value).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

let currentScanData = null;
let activeModalLeak = null;

document.addEventListener("DOMContentLoaded", () => {
    fetchLatestScan();
    setupEventListeners();
});

function setupEventListeners() {
    // Botón de escaneo en vivo
    document.getElementById("triggerScanBtn").addEventListener("click", triggerLiveScan);

    // Filtros de búsqueda y severidad
    document.getElementById("tableSearchInput").addEventListener("input", filterTableEvents);
    document.getElementById("severityFilter").addEventListener("change", filterTableEvents);

    // Modales
    document.getElementById("closeModalBtn").addEventListener("click", closeModal);
    document.getElementById("resolveTicketBtn").addEventListener("click", () => {
        if (activeModalLeak) {
            activeModalLeak.status = "RESOLVED";
            closeModal();
            renderTable(currentScanData.events);
            alert("Hallazgo ocultado en esta sesión. Revocar la clave y limpiar el historial de Git sigue siendo un paso manual.");
        }
    });

    document.getElementById("copyRunbookBtn").addEventListener("click", () => {
        const text = document.getElementById("modalRemediationCode").innerText;
        navigator.clipboard.writeText(text);
        document.getElementById("copyRunbookBtn").innerText = "✔ COPIED!";
        setTimeout(() => {
            document.getElementById("copyRunbookBtn").innerText = "📋 COPY RUNBOOK";
        }, 2000);
    });
}

async function fetchLatestScan() {
    try {
        const response = await fetch("/api/scans/latest");
        if (response.ok) {
            currentScanData = await response.json();
            updateDashboard(currentScanData);
        }
    } catch (err) {
        console.error("Error cargando datos:", err);
    }
}

async function triggerLiveScan() {
    const loader = document.getElementById("scanLoader");
    const progressFill = document.getElementById("scanProgressFill");
    loader.classList.remove("hidden");
    progressFill.style.width = "10%";

    // Simular animación de progreso de análisis y filtro IA
    let progress = 10;
    const interval = setInterval(() => {
        progress += Math.floor(Math.random() * 25) + 10;
        if (progress > 90) progress = 90;
        progressFill.style.width = `${progress}%`;
    }, 250);

    try {
        const response = await fetch("/api/scan/trigger", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
        });
        clearInterval(interval);
        progressFill.style.width = "100%";

        setTimeout(async () => {
            loader.classList.add("hidden");
            if (response.ok) {
                currentScanData = await response.json();
                updateDashboard(currentScanData);
            }
        }, 500);
    } catch (err) {
        clearInterval(interval);
        loader.classList.add("hidden");
        alert("Error al disparar escaneo. Asegúrate de que server.py esté en ejecución.");
    }
}

function updateDashboard(data) {
    if (!data) return;

    // 1. KPI Top Cards
    document.getElementById("kpiScanned").innerText = data.metrics.total_artifacts_scanned;
    document.getElementById("kpiNoiseReduction").innerText = data.metrics.noise_reduction_rate;
    document.getElementById("kpiActiveLeaks").innerText = data.metrics.active_leaks;
    document.getElementById("kpiRiskScore").innerHTML = `${data.metrics.risk_score}<span>/100</span>`;

    // 2. Severity Breakdown (Donut & Leyenda)
    const sev = data.severity_breakdown || {};
    const crit = sev.CRITICAL || 0;
    const high = sev.HIGH || 0;
    const med = sev.MEDIUM || 0;
    const low = sev.LOW || 0;
    const total = crit + high + med + low;

    document.getElementById("donutTotal").innerText = total;
    document.getElementById("countCritical").innerText = crit;
    document.getElementById("countHigh").innerText = high;
    document.getElementById("countMedium").innerText = med;
    document.getElementById("countLow").innerText = low;

    // Actualizar trazos SVG del donut
    if (total > 0) {
        const critPct = Math.round((crit / total) * 100);
        const highPct = Math.round((high / total) * 100);
        document.getElementById("donutCritical").setAttribute("stroke-dasharray", `${critPct}, 100`);
        document.getElementById("donutHigh").setAttribute("stroke-dasharray", `${highPct}, 100`);
        document.getElementById("donutHigh").setAttribute("stroke-dashoffset", `-${critPct}`);
    }

    // 3. Leak Types Matrix (Barritas de progreso)
    renderLeakTypes(data.leak_type_breakdown || {});

    // 4. Tabla de hallazgos
    renderTable(data.events || []);
}

function renderLeakTypes(typesDict) {
    const container = document.getElementById("leakTypesContainer");
    container.innerHTML = "";

    const colors = ["#ff2a6d", "#ffa300", "#00f0ff", "#05d580", "#a855f7"];
    let idx = 0;

    let totalLeaks = Object.values(typesDict).reduce((a, b) => a + b, 0);
    if (totalLeaks === 0) totalLeaks = 1;

    for (const [typeName, count] of Object.entries(typesDict)) {
        const percentage = Math.max(10, Math.round((count / totalLeaks) * 100));
        const color = colors[idx % colors.length];

        const row = document.createElement("div");
        row.className = "leak-type-row";
        row.innerHTML = `
            <div class="type-info">
                <span>${esc(typeName)}</span>
                <span style="color: ${color}; font-weight: 700;">${count} detections (${percentage}%)</span>
            </div>
            <div class="type-bar-bg">
                <div class="type-bar-fill" style="width: ${percentage}%; background: ${color}; box-shadow: 0 0 8px ${color};"></div>
            </div>
        `;
        container.appendChild(row);
        idx++;
    }
}

function renderTable(events) {
    const tbody = document.getElementById("siemTableBody");
    tbody.innerHTML = "";

    const searchTerm = document.getElementById("tableSearchInput").value.toLowerCase();
    const filterSev = document.getElementById("severityFilter").value;

    const filtered = events.filter(ev => {
        const matchesSearch = ev.file_path.toLowerCase().includes(searchTerm) ||
                              ev.pattern_name.toLowerCase().includes(searchTerm) ||
                              ev.leak_type.toLowerCase().includes(searchTerm);
        const matchesSev = filterSev === "ALL" || ev.severity === filterSev;
        return matchesSearch && matchesSev && ev.status !== "RESOLVED";
    });

    if (filtered.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 2rem;">✔ No se encontraron fugas activas con los criterios seleccionados.</td></tr>`;
        return;
    }

    for (const ev of filtered) {
        const tr = document.createElement("tr");
        const sevLower = ev.severity.toLowerCase();

        tr.innerHTML = `
            <td><span class="badge ${esc(sevLower)}">${esc(ev.severity)}</span></td>
            <td style="font-weight: 600;">${esc(ev.leak_type)}</td>
            <td><span class="code-font">${esc(ev.file_path)}:${esc(ev.line_number)}</span></td>
            <td style="font-family: var(--font-mono); color: #e2e8f0;">${esc(ev.masked_secret)}</td>
            <td style="font-family: var(--font-mono); color: var(--text-secondary);">${esc(ev.entropy)} bits</td>
            <td style="color: var(--color-low); font-weight: 700;">${Math.round(ev.confidence * 100)}%</td>
            <td>
                <button class="btn-action" onclick="openRemediationModal('${ev.id}')">📋 REMEDIATE</button>
            </td>
        `;
        tbody.appendChild(tr);
    }
}

function filterTableEvents() {
    if (currentScanData && currentScanData.events) {
        renderTable(currentScanData.events);
    }
}

function openRemediationModal(leakId) {
    const ev = currentScanData.events.find(e => e.id === leakId);
    if (!ev) return;

    activeModalLeak = ev;

    document.getElementById("modalLeakType").innerText = `${ev.pattern_name} (${ev.leak_type})`;
    
    const badge = document.getElementById("modalSeverityBadge");
    badge.className = `badge ${ev.severity.toLowerCase()}`;
    badge.innerText = `${ev.severity} SEVERITY`;

    document.getElementById("modalFilePath").innerText = `${ev.file_path}:L${ev.line_number}`;
    document.getElementById("modalAiAnalysis").innerText = ev.ai_analysis || "Fuga confirmada por motor heurístico de alta precisión SOC.";
    document.getElementById("modalRemediationCode").innerText = ev.remediation_steps || "git filter-repo --path ...";

    document.getElementById("remediationModal").classList.remove("hidden");
}

function closeModal() {
    document.getElementById("remediationModal").classList.add("hidden");
}
