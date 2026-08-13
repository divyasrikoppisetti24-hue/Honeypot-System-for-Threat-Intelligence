// --- DASHBOARD STATE CONTROLLER ---
const state = {
    currentPage: 1,
    rowsLimit: 10,
    includeDemo: false,
    searchIp: "",
    selectedDate: "",
    selectedProtocol: "",
    sortOrder: "desc",
    
    // Chart References
    charts: {
        overTime: null,
        protocols: null,
        sourceIPs: null,
        eventTypes: null
    }
};

// --- INITIALIZATION ---
document.addEventListener("DOMContentLoaded", () => {
    // Check local storage for demo toggle state to keep page state on refresh
    const savedDemoState = localStorage.getItem("honeypot_include_demo");
    if (savedDemoState !== null) {
        state.includeDemo = savedDemoState === "true";
        document.getElementById("demoToggle").checked = state.includeDemo;
    }

    initCharts();
    setupEventListeners();
    refreshDashboard();
    
    // Auto Refresh Loop (Every 3 seconds for real-time monitoring)
    setInterval(() => {
        refreshDashboard(true); // silent refresh (does not reset search input cursor)
    }, 3000);
});

// --- REFRESH ACTIONS ---
function refreshDashboard(isSilent = false) {
    if (!isSilent) {
        // Show spinner / loading states if desired
    }
    
    fetchStats();
    fetchEvents();
    fetchCharts();
}

// --- API COMMUNICATIONS ---

// 1. Fetch Summary Stats Card
async function fetchStats() {
    try {
        const response = await fetch(`/api/stats?include_demo=${state.includeDemo}`);
        const data = await response.json();
        
        if (data.error) {
            console.error("API Error stats:", data.error);
            return;
        }

        // Update card metrics
        document.getElementById("valTotalEvents").innerText = data.total_events.toLocaleString();
        document.getElementById("valEventsToday").innerText = data.events_today.toLocaleString();
        document.getElementById("valUniqueIPs").innerText = data.unique_ips.toLocaleString();
        
        // Update Honeypot Running Status
        const statusCard = document.getElementById("cardStatus");
        const statusText = document.getElementById("valStatus");
        const statusDesc = document.getElementById("valStatusDesc");
        const statusIcon = statusCard.querySelector(".metric-icon");

        if (data.honeypot_status === "Active") {
            statusCard.classList.add("active-status");
            statusText.innerText = "ACTIVE";
            statusDesc.innerText = "Listening on port 5050";
            statusIcon.className = "metric-icon status-active-icon";
        } else {
            statusCard.classList.remove("active-status");
            statusText.innerText = "OFFLINE";
            statusDesc.innerText = "Run: python honeypot.py";
            statusIcon.className = "metric-icon status-offline-icon";
        }
    } catch (err) {
        console.error("Error loading stats:", err);
    }
}

// 2. Fetch Log Explorer Events Table
async function fetchEvents() {
    try {
        const url = `/api/events?page=${state.currentPage}` +
                    `&limit=${state.rowsLimit}` +
                    `&search_ip=${encodeURIComponent(state.searchIp)}` +
                    `&date=${state.selectedDate}` +
                    `&protocol=${state.selectedProtocol}` +
                    `&sort=${state.sortOrder}` +
                    `&include_demo=${state.includeDemo}`;
                    
        const response = await fetch(url);
        const data = await response.json();
        
        if (data.error) {
            console.error("API Error events:", data.error);
            return;
        }

        renderEventsTable(data.events);
        updatePagination(data.total_count);
    } catch (err) {
        console.error("Error loading events:", err);
    }
}

// 3. Fetch Chart Aggregations
async function fetchCharts() {
    try {
        const response = await fetch(`/api/charts?include_demo=${state.includeDemo}`);
        const data = await response.json();
        
        if (data.error) {
            console.error("API Error charts:", data.error);
            return;
        }

        updateChartsData(data);
    } catch (err) {
        console.error("Error loading charts:", err);
    }
}

// --- RENDER FUNCTIONS ---

// Populates HTML Table Rows
function renderEventsTable(events) {
    const tbody = document.getElementById("logsTableBody");
    tbody.innerHTML = "";
    
    if (events.length === 0) {
        tbody.innerHTML = `<tr><td colspan="9" class="no-data">No threat events match current filter criteria.</td></tr>`;
        return;
    }
    
    events.forEach(ev => {
        const tr = document.createElement("tr");
        
        // Protocol Badge Class
        let protoBadgeClass = "badge-other";
        const protoUpper = ev.protocol.toUpperCase();
        if (protoUpper === "TCP") protoBadgeClass = "badge-tcp";
        else if (protoUpper === "SSH") protoBadgeClass = "badge-ssh";
        else if (protoUpper === "HTTP" || protoUpper === "HTTPS") protoBadgeClass = "badge-http";
        
        // Demo Badge Class
        const dataModeBadge = ev.is_demo === 1 
            ? `<span class="badge badge-demo">DEMO</span>` 
            : `<span class="badge badge-real">REAL</span>`;
            
        // Status Badge Class
        const statusClass = ev.status.toLowerCase().includes("closed") ? "badge-status-closed" : "badge-status-blocked";

        tr.innerHTML = `
            <td>#${ev.id}</td>
            <td class="highlight-red">${escapeHtml(ev.source_ip)}</td>
            <td>${ev.source_port}</td>
            <td class="highlight-cyan">${ev.destination_port}</td>
            <td><span class="badge ${protoBadgeClass}">${escapeHtml(ev.protocol)}</span></td>
            <td>${escapeHtml(ev.event_type)}</td>
            <td>${ev.timestamp}</td>
            <td><span class="badge ${statusClass}">${escapeHtml(ev.status)}</span></td>
            <td>${dataModeBadge}</td>
        `;
        
        // Store connection metadata in dataset for details modal lookup
        tr.dataset.eventObj = JSON.stringify(ev);
        tr.addEventListener("click", () => openEventModal(ev));
        
        tbody.appendChild(tr);
    });
}

// Controls Pagination Numbers and Buttons
function updatePagination(totalCount) {
    const totalPages = Math.max(1, Math.ceil(totalCount / state.rowsLimit));
    
    // Bounds clamping
    if (state.currentPage > totalPages) {
        state.currentPage = totalPages;
    }
    
    document.getElementById("paginationInfo").innerText = `Page ${state.currentPage} of ${totalPages}`;
    document.getElementById("logSummaryText").innerText = `Showing ${Math.min(totalCount, state.rowsLimit * state.currentPage)} of ${totalCount.toLocaleString()} events`;
    
    document.getElementById("btnPrevPage").disabled = state.currentPage === 1;
    document.getElementById("btnNextPage").disabled = state.currentPage === totalPages;
}

// --- CHART MANAGEMENT ---

// Initialize Chart.js Options with Cyberpunk Aesthetic
function initCharts() {
    const fontConfig = {
        family: "'Outfit', sans-serif",
        color: "#94a3b8"
    };

    const gridConfig = {
        color: "rgba(255, 255, 255, 0.04)",
        drawTicks: false
    };

    // 1. Line Chart: Events Over Time
    const ctxOverTime = document.getElementById("chartOverTime").getContext("2d");
    state.charts.overTime = new Chart(ctxOverTime, {
        type: "line",
        data: { labels: [], datasets: [{ label: "Alerts", data: [], borderColor: "#06b6d4", backgroundColor: "rgba(6, 182, 212, 0.05)", fill: true, tension: 0.35, borderWidth: 2 }] },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: gridConfig, ticks: { color: "#94a3b8" } },
                y: { grid: gridConfig, ticks: { color: "#94a3b8", stepSize: 1 } }
            }
        }
    });

    // 2. Bar Chart: Protocols
    const ctxProtocols = document.getElementById("chartProtocols").getContext("2d");
    state.charts.protocols = new Chart(ctxProtocols, {
        type: "bar",
        data: { labels: [], datasets: [{ data: [], backgroundColor: ["#06b6d4", "#ef4444", "#10b981", "#f59e0b", "#8b5cf6", "#3b82f6"], borderWidth: 0 }] },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: { display: false }, ticks: { color: "#94a3b8" } },
                y: { grid: gridConfig, ticks: { color: "#94a3b8", stepSize: 1 } }
            }
        }
    });

    // 3. Horizontal Bar Chart: Top IPs
    const ctxIPs = document.getElementById("chartSourceIPs").getContext("2d");
    state.charts.sourceIPs = new Chart(ctxIPs, {
        type: "bar",
        data: { labels: [], datasets: [{ data: [], backgroundColor: "#ef4444", borderWidth: 0 }] },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: gridConfig, ticks: { color: "#94a3b8", stepSize: 1 } },
                y: { grid: { display: false }, ticks: { color: "#94a3b8" } }
            }
        }
    });

    // 4. Doughnut Chart: Event Types
    const ctxTypes = document.getElementById("chartEventTypes").getContext("2d");
    state.charts.eventTypes = new Chart(ctxTypes, {
        type: "doughnut",
        data: { labels: [], datasets: [{ data: [], backgroundColor: ["#10b981", "#f59e0b", "#ef4444", "#06b6d4"], borderWidth: 1, borderColor: "#090c10" }] },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: "right",
                    labels: { color: "#94a3b8", boxWidth: 12, font: { family: "'Outfit', sans-serif", size: 10 } }
                }
            }
        }
    });
}

// Push updates into the chart objects dynamically
function updateChartsData(chartData) {
    // 1. Time Series Line Chart
    const timeLabels = Object.keys(chartData.over_time);
    const timeCounts = Object.values(chartData.over_time);
    state.charts.overTime.data.labels = timeLabels;
    state.charts.overTime.data.datasets[0].data = timeCounts;
    state.charts.overTime.update();

    // 2. Protocols Bar Chart
    const protocolLabels = Object.keys(chartData.by_protocol);
    const protocolCounts = Object.values(chartData.by_protocol);
    state.charts.protocols.data.labels = protocolLabels;
    state.charts.protocols.data.datasets[0].data = protocolCounts;
    state.charts.protocols.update();

    // 3. Top IPs Horizonal Bar Chart
    const ipLabels = Object.keys(chartData.top_ips);
    const ipCounts = Object.values(chartData.top_ips);
    state.charts.sourceIPs.data.labels = ipLabels;
    state.charts.sourceIPs.data.datasets[0].data = ipCounts;
    state.charts.sourceIPs.update();

    // 4. Event Types Doughnut Chart
    const typeLabels = Object.keys(chartData.by_type);
    const typeCounts = Object.values(chartData.by_type);
    state.charts.eventTypes.data.labels = typeLabels;
    state.charts.eventTypes.data.datasets[0].data = typeCounts;
    state.charts.eventTypes.update();
}

// --- THREAT DETAILS MODAL ---
function openEventModal(event) {
    document.getElementById("mdEventId").innerText = `#${event.id}`;
    document.getElementById("mdTimestamp").innerText = event.timestamp;
    document.getElementById("mdSourceIp").innerText = event.source_ip;
    document.getElementById("mdSourcePort").innerText = event.source_port;
    document.getElementById("mdDestIp").innerText = event.destination_ip;
    document.getElementById("mdDestPort").innerText = event.destination_port;
    document.getElementById("mdProtocol").innerText = event.protocol;
    document.getElementById("mdStatus").innerText = event.status;
    document.getElementById("mdEventType").innerText = event.event_type;

    // Display REAL vs DEMO banners with distinct styles
    const banner = document.getElementById("modalEventBanner");
    if (event.is_demo === 1) {
        banner.className = "modal-banner banner-demo";
        banner.innerText = "DEMO EVENT — NOT REAL ATTACK DATA";
    } else {
        banner.className = "modal-banner banner-real";
        banner.innerText = "REAL HONEYPOT EVENT";
    }

    // Dynamic explanatory analysis based on protocol/type
    let explanation = "";
    if (event.is_demo === 1) {
        explanation = `This simulation represents a '${event.event_type}' trigger. `;
        if (event.protocol === "SSH") {
            explanation += "Automated attacker botnets scan port 22 to launch credential brute-force routines. Because this is a simulated demo event, no socket connections were actually received for this entry.";
        } else if (event.protocol === "HTTP" || event.protocol === "HTTPS") {
            explanation += "Web scanners probe port 80/443 for active servers to scrape pages, detect unpatched frameworks, or locate vulnerable administration portals.";
        } else {
            explanation += "Simulated probing of target port. Probes on this service are common during the intelligence-gathering reconnaissance phase of cyber threats.";
        }
    } else {
        // Real Event Captured
        explanation = `This event records a real-world connection attempt captured by the honeypot listener. `;
        if (event.destination_port === 5050) {
            explanation += `A socket link was established on local port 5050 from host address ${event.source_ip}:${event.source_port}. `;
            explanation += `The Honeypot Sentinel intercepted the TCP session, collected source characteristics (such as IP and port), logged the information securely, and immediately terminated the link to safeguard host resources.`;
        } else {
            explanation += `A socket link was received on destination port ${event.destination_port} from address ${event.source_ip}:${event.source_port}. `;
            explanation += `The connection was registered as an active protocol link attempt and safely disconnected.`;
        }
    }
    document.getElementById("mdExplanation").innerText = explanation;

    document.getElementById("eventModal").classList.add("active");
}

function closeEventModal() {
    document.getElementById("eventModal").classList.remove("active");
}

// --- EVENT HANDLERS SETUP ---
function setupEventListeners() {
    // 1. Demo Mode Toggle Switch
    const demoToggle = document.getElementById("demoToggle");
    demoToggle.addEventListener("change", (e) => {
        state.includeDemo = e.target.checked;
        localStorage.setItem("honeypot_include_demo", state.includeDemo);
        state.currentPage = 1; // Reset to page 1 to prevent indexing issues
        refreshDashboard();
    });

    // 2. Generate Demo Data Button
    document.getElementById("btnGenerateDemo").addEventListener("click", async () => {
        try {
            const response = await fetch("/api/demo/generate", { method: "POST" });
            const data = await response.json();
            if (data.status === "success") {
                // Automatically turn on 'Include Demo Data' to show results immediately
                state.includeDemo = true;
                demoToggle.checked = true;
                localStorage.setItem("honeypot_include_demo", true);
                refreshDashboard();
            }
        } catch (err) {
            console.error("Error generating demo:", err);
        }
    });

    // 3. Clear Demo Data Button
    document.getElementById("btnClearDemo").addEventListener("click", async () => {
        try {
            const response = await fetch("/api/demo/clear", { method: "POST" });
            const data = await response.json();
            if (data.status === "success") {
                refreshDashboard();
            }
        } catch (err) {
            console.error("Error clearing demo:", err);
        }
    });

    // 4. Manual Refresh Button
    document.getElementById("btnRefresh").addEventListener("click", () => {
        refreshDashboard();
    });

    // 5. Search Filters
    const filterSearch = document.getElementById("filterSearch");
    filterSearch.addEventListener("input", (e) => {
        state.searchIp = e.target.value;
        state.currentPage = 1;
        fetchEvents();
    });

    const filterDate = document.getElementById("filterDate");
    filterDate.addEventListener("change", (e) => {
        state.selectedDate = e.target.value;
        state.currentPage = 1;
        fetchEvents();
    });

    const filterProtocol = document.getElementById("filterProtocol");
    filterProtocol.addEventListener("change", (e) => {
        state.selectedProtocol = e.target.value;
        state.currentPage = 1;
        fetchEvents();
    });

    const filterSort = document.getElementById("filterSort");
    filterSort.addEventListener("change", (e) => {
        state.sortOrder = e.target.value;
        state.currentPage = 1;
        fetchEvents();
    });

    // 6. Reset Filters Button
    document.getElementById("btnClearFilters").addEventListener("click", () => {
        filterSearch.value = "";
        filterDate.value = "";
        filterProtocol.value = "";
        filterSort.value = "desc";
        
        state.searchIp = "";
        state.selectedDate = "";
        state.selectedProtocol = "";
        state.sortOrder = "desc";
        state.currentPage = 1;
        
        fetchEvents();
    });

    // 7. Limit Select Dropdown
    document.getElementById("pageLimit").addEventListener("change", (e) => {
        state.rowsLimit = parseInt(e.target.value);
        state.currentPage = 1;
        fetchEvents();
    });

    // 8. Pagination Clicks
    document.getElementById("btnPrevPage").addEventListener("click", () => {
        if (state.currentPage > 1) {
            state.currentPage--;
            fetchEvents();
        }
    });

    document.getElementById("btnNextPage").addEventListener("click", () => {
        state.currentPage++;
        fetchEvents();
    });

    // 9. Modal Closing Handlers
    document.getElementById("btnModalClose").addEventListener("click", closeEventModal);
    document.getElementById("btnModalCloseFooter").addEventListener("click", closeEventModal);
    
    // Close modal if user clicks outside the card
    document.getElementById("eventModal").addEventListener("click", (e) => {
        if (e.target.id === "eventModal") {
            closeEventModal();
        }
    });

    // Escape Key Modal Close
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
            closeEventModal();
        }
    });
}

// --- UTILITIES ---
function escapeHtml(str) {
    if (!str) return "";
    return str
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}
