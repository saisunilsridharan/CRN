// crn Web UI
const API_BASE = '/api/v1';
let currentScanId = null;
let eventSource = null;
let isScanning = false;
let monitorDetailScanId = null;
let monitorEventSource = null;

// Host-grouped data
let hostMap = {};
let monitorHostMap = {};
let currentHostDetail = null;       // IP of currently viewed host (scanner tab)
let monitorCurrentHostDetail = null; // IP of currently viewed host (monitor tab)
let scanPorts = '';                  // Captured port range from form

// Sort state per context
let sortState = {
    summary:        { column: 'address', direction: 'asc' },
    detail:         { column: 'port', direction: 'asc' },
    monitorSummary: { column: 'address', direction: 'asc' },
    monitorDetail:  { column: 'port', direction: 'asc' },
};

// Throttle flag for renderSummary during fast scans
let summaryRafPending = false;

// DOM Elements
const scanForm = document.getElementById('scanForm');
const scanBtn = document.getElementById('scanBtn');
const stopBtn = document.getElementById('stopBtn');
const progressSection = document.getElementById('progressSection');
const progressBar = document.getElementById('progressBar');
const progressText = document.getElementById('progressText');
const eventLog = document.getElementById('eventLog');
const filterInput = document.getElementById('filterInput');
const resultsSummary = document.getElementById('resultsSummary');

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    refreshMonitor();
    loadInterfaceOptions();

    // Column sorting for all sortable headers
    document.querySelectorAll('th.sortable').forEach(th => {
        th.addEventListener('click', () => {
            const col = th.dataset.sort;
            const context = th.dataset.context;
            if (!context) return;
            const st = sortState[context];
            if (st.column === col) {
                st.direction = st.direction === 'asc' ? 'desc' : 'asc';
            } else {
                st.column = col;
                st.direction = 'asc';
            }
            // Update sort indicators within the same table
            const table = th.closest('table');
            table.querySelectorAll('th').forEach(t => t.classList.remove('sort-asc', 'sort-desc'));
            th.classList.add(st.direction === 'asc' ? 'sort-asc' : 'sort-desc');

            // Re-render the appropriate view
            if (context === 'summary') renderSummary('scanner');
            else if (context === 'detail') renderHostPorts(hostMap[currentHostDetail], 'scanner');
            else if (context === 'monitorSummary') renderSummary('monitor');
            else if (context === 'monitorDetail') renderHostPorts(monitorHostMap[monitorCurrentHostDetail], 'monitor');
        });
    });

    // Filter input
    filterInput.addEventListener('input', () => {
        renderSummary('scanner');
    });
});

// Form submission
scanForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    await startScan();
});

// ==================== TAB NAVIGATION ====================

function showTab(tabName, e) {
    document.querySelectorAll('.tab-content').forEach(t => t.classList.add('hidden'));
    document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));

    document.getElementById('tab-' + tabName).classList.remove('hidden');
    (e || event).target.classList.add('active');

    if (tabName === 'monitor') {
        refreshMonitor();
    } else if (tabName === 'network') {
        loadNetworkInfo();
    } else if (tabName === 'agent') {
        loadAgentConfig();
    }
}

// ==================== INTERFACE DROPDOWN ====================

async function loadInterfaceOptions() {
    const sel = document.getElementById('sourceInterface');
    if (!sel) return;
    try {
        const res = await fetch(`${API_BASE}/network/interfaces`);
        if (!res.ok) return;
        const ifaces = await res.json();
        // Keep the "Auto (default)" option, add interfaces
        for (const iface of ifaces) {
            const opt = document.createElement('option');
            opt.value = iface.ip;
            const label = iface.is_loopback ? ' (loopback)' : '';
            opt.textContent = `${iface.name} - ${iface.ip}${label}`;
            sel.appendChild(opt);
        }
        // Auto-select first non-loopback interface as default
        const firstReal = ifaces.find(i => !i.is_loopback);
        if (firstReal) {
            sel.value = firstReal.ip;
        }
    } catch (_) {
        // silently fail — dropdown will just have "Auto"
    }
}

// ==================== SCANNER TAB ====================

function setScanningState(scanning) {
    isScanning = scanning;
    if (scanning) {
        scanBtn.disabled = true;
        scanBtn.textContent = 'Scanning...';
        stopBtn.classList.remove('hidden');
        stopBtn.disabled = false;
        stopBtn.textContent = 'Stop Scan';
    } else {
        scanBtn.disabled = false;
        scanBtn.textContent = 'Start Scan';
        stopBtn.classList.add('hidden');
    }
}

async function startScan() {
    const targets = document.getElementById('targets').value
        .split(',')
        .map(t => t.trim())
        .filter(t => t);

    if (targets.length === 0) {
        alert('Please enter at least one target');
        return;
    }

    scanPorts = document.getElementById('ports').value;

    const sourceIp = document.getElementById('sourceInterface').value;
    const request = {
        targets,
        ports: scanPorts,
        scan_type: document.getElementById('scanType').value,
        concurrency: parseInt(document.getElementById('concurrency').value),
        timeout_ms: parseInt(document.getElementById('timeout').value),
        service_detection: document.getElementById('serviceDetection').checked,
        os_detection: document.getElementById('osDetection').checked,
    };
    if (sourceIp) {
        request.source_ip = sourceIp;
    }

    setScanningState(true);
    hostMap = {};
    currentHostDetail = null;
    eventLog.innerHTML = '';
    progressBar.style.width = '0%';
    progressBar.style.background = '';
    progressText.textContent = '0%';
    progressSection.classList.remove('hidden');

    // Show summary section, hide detail
    document.getElementById('resultsSummarySection').classList.remove('hidden');
    document.getElementById('hostDetailSection').classList.add('hidden');
    document.getElementById('summaryBody').innerHTML = '';

    try {
        const res = await fetch(`${API_BASE}/scans`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(request),
        });

        if (!res.ok) {
            const err = await res.text();
            throw new Error(err);
        }

        const data = await res.json();
        currentScanId = data.scan_id;
        addLogEvent('Scan started: ' + currentScanId, '');
        connectSSE(currentScanId);
    } catch (err) {
        addLogEvent('Error: ' + err.message, 'error');
        setScanningState(false);
    }
}

async function stopScanClick() {
    if (!currentScanId) return;

    stopBtn.disabled = true;
    stopBtn.textContent = 'Stopping...';
    addLogEvent('Stopping scan...', 'error');

    try {
        await fetch(`${API_BASE}/scans/${currentScanId}`, { method: 'DELETE' });
    } catch (err) {
        addLogEvent('Failed to stop: ' + err.message, 'error');
    }
}

function connectSSE(scanId) {
    if (eventSource) {
        eventSource.close();
        eventSource = null;
    }

    eventSource = new EventSource(`${API_BASE}/scans/${scanId}/events`);

    eventSource.addEventListener('scan_started', (e) => {
        const data = JSON.parse(e.data);
        addLogEvent(`Scanning ${data.total_targets} host(s), ${data.total_ports} port(s)`, '');
    });

    eventSource.addEventListener('host_discovered', (e) => {
        const data = JSON.parse(e.data);
        if (!hostMap[data.host]) {
            hostMap[data.host] = {
                address: data.host,
                hostname: '',
                os: '',
                ports: [],
                scannedRange: scanPorts,
                status: 'up',
            };
        }
        addLogEvent(`Host discovered: ${data.host}`, '');
        throttledRenderSummary('scanner');
    });

    eventSource.addEventListener('port_found', (e) => {
        const data = JSON.parse(e.data);
        if (!hostMap[data.host]) {
            hostMap[data.host] = {
                address: data.host,
                hostname: '',
                os: '',
                ports: [],
                scannedRange: scanPorts,
                status: 'up',
            };
        }
        hostMap[data.host].ports.push({
            port: data.port,
            protocol: data.protocol,
            state: data.state,
            service: '',
            version: '',
            info: '',
        });
        addLogEvent(`${data.port}/${data.protocol} ${data.state} on ${data.host}`, 'port-found');
        throttledRenderSummary('scanner');
        // If detail view is open for this host, update it too
        if (currentHostDetail === data.host) {
            renderHostPorts(hostMap[data.host], 'scanner');
        }
    });

    eventSource.addEventListener('service_detected', (e) => {
        const data = JSON.parse(e.data);
        if (hostMap[data.host]) {
            const port = hostMap[data.host].ports.find(p => p.port === data.port);
            if (port) {
                port.service = data.service.name || '';
                port.version = [data.service.product, data.service.version].filter(Boolean).join(' ');
            }
        }
        addLogEvent(`Service: ${data.host}:${data.port} -> ${data.service.name}`, 'service');
        throttledRenderSummary('scanner');
        if (currentHostDetail === data.host) {
            renderHostPorts(hostMap[data.host], 'scanner');
        }
    });

    eventSource.addEventListener('progress', (e) => {
        const data = JSON.parse(e.data);
        const pct = Math.round(data.percent);
        progressBar.style.width = pct + '%';
        progressText.textContent = pct + '%';
    });

    eventSource.addEventListener('scan_complete', (e) => {
        const data = JSON.parse(e.data);
        const duration = (data.duration_ms / 1000).toFixed(2);
        addLogEvent(`Scan complete in ${duration}s`, '');
        progressBar.style.width = '100%';
        progressText.textContent = '100%';
        // Re-fetch full results for hostname/OS info
        fetchFullResults(scanId);
        finishScan();
    });

    eventSource.addEventListener('scan_cancelled', (e) => {
        const data = JSON.parse(e.data);
        addLogEvent(`Scan stopped: ${data.reason}`, 'error');
        progressBar.style.background = 'linear-gradient(90deg, var(--danger), #dc2626)';
        finishScan();
    });

    eventSource.addEventListener('error', (e) => {
        if (e.data) {
            try {
                const data = JSON.parse(e.data);
                addLogEvent('Error: ' + data.message, 'error');
            } catch (_) {}
        }
    });

    eventSource.addEventListener('done', () => {
        finishScan();
    });

    let errorCount = 0;
    eventSource.onerror = () => {
        errorCount++;
        if (errorCount > 5) {
            finishScan();
        }
    };
}

async function fetchFullResults(scanId) {
    try {
        const res = await fetch(`${API_BASE}/scans/${scanId}`);
        const data = await res.json();
        if (data.hosts && data.hosts.length > 0) {
            hostMap = buildHostMapFromResult(data);
            renderSummary('scanner');
            if (currentHostDetail && hostMap[currentHostDetail]) {
                renderHostPorts(hostMap[currentHostDetail], 'scanner');
                renderHostDetailInfo(hostMap[currentHostDetail], 'scanner');
            }
        }
    } catch (_) {}
}

function finishScan() {
    if (eventSource) {
        eventSource.close();
        eventSource = null;
    }
    setScanningState(false);
    currentScanId = null;
    refreshMonitor();
}

function addLogEvent(message, className) {
    const div = document.createElement('div');
    div.className = 'event ' + className;
    const time = new Date().toLocaleTimeString();
    div.textContent = `[${time}] ${message}`;
    eventLog.appendChild(div);
    eventLog.scrollTop = eventLog.scrollHeight;
}

// ==================== HOST MAP BUILDER ====================

function buildHostMapFromResult(data) {
    const map = {};
    const portsRange = data.ports || data.request?.ports || '';
    if (data.hosts) {
        for (const host of data.hosts) {
            const addr = host.address;
            map[addr] = {
                address: addr,
                hostname: host.hostname || '',
                os: host.os || '',
                ports: (host.ports || []).map(p => ({
                    port: p.port,
                    protocol: p.protocol,
                    state: p.state,
                    service: p.service ? (p.service.name || '') : '',
                    version: p.service ? [p.service.product, p.service.version].filter(Boolean).join(' ') : '',
                    info: p.service?.info || '',
                })),
                scannedRange: portsRange,
                status: 'up',
            };
        }
    }
    return map;
}

// ==================== RENDER SUMMARY ====================

function throttledRenderSummary(context) {
    if (summaryRafPending) return;
    summaryRafPending = true;
    requestAnimationFrame(() => {
        summaryRafPending = false;
        renderSummary(context);
    });
}

function renderSummary(context) {
    const isMonitor = context === 'monitor';
    const map = isMonitor ? monitorHostMap : hostMap;
    const bodyId = isMonitor ? 'monitorSummaryBody' : 'summaryBody';
    const sortCtx = isMonitor ? 'monitorSummary' : 'summary';

    const tbody = document.getElementById(bodyId);
    if (!tbody) return;

    const filter = isMonitor ? '' : (filterInput.value || '').toLowerCase();
    const st = sortState[sortCtx];

    // Build array from map
    let hosts = Object.values(map);

    // Filter
    if (filter) {
        hosts = hosts.filter(h =>
            h.address.toLowerCase().includes(filter) ||
            h.hostname.toLowerCase().includes(filter)
        );
    }

    // Sort
    hosts.sort((a, b) => {
        let va, vb;
        if (st.column === 'openPorts') {
            va = a.ports.filter(p => p.state === 'open').length;
            vb = b.ports.filter(p => p.state === 'open').length;
        } else {
            va = a[st.column] || '';
            vb = b[st.column] || '';
        }
        if (va < vb) return st.direction === 'asc' ? -1 : 1;
        if (va > vb) return st.direction === 'asc' ? 1 : -1;
        return 0;
    });

    tbody.innerHTML = '';
    for (const host of hosts) {
        const openCount = host.ports.filter(p => p.state === 'open').length;
        const tr = document.createElement('tr');
        tr.className = 'summary-row';
        tr.addEventListener('click', () => showHostDetail(host.address, context));
        tr.innerHTML = `
            <td>${esc(host.address)}</td>
            <td>${esc(host.hostname) || '<span style="color:var(--text-secondary)">-</span>'}</td>
            <td><span class="port-count ${openCount === 0 ? 'zero' : ''}">${openCount}</span></td>
            <td>${esc(host.scannedRange) || '-'}</td>
            <td><span class="host-status-${host.status === 'up' ? 'up' : 'down'}">${host.status || 'up'}</span></td>
            <td><button class="btn-small btn-export" onclick="event.stopPropagation(); showHostDetail('${esc(host.address)}', '${context}')">View</button></td>
        `;
        tbody.appendChild(tr);
    }

    if (!isMonitor && resultsSummary) {
        resultsSummary.textContent = `${hosts.length} host(s)`;
    }
}

// ==================== HOST DETAIL VIEW ====================

function showHostDetail(address, context) {
    const isMonitor = context === 'monitor';
    const map = isMonitor ? monitorHostMap : hostMap;
    const host = map[address];
    if (!host) return;

    if (isMonitor) {
        monitorCurrentHostDetail = address;
        document.getElementById('monitorResultsSummarySection').classList.add('hidden');
        document.getElementById('monitorHostDetailSection').classList.remove('hidden');
        renderHostDetailInfo(host, context);
        renderHostPorts(host, context);
    } else {
        currentHostDetail = address;
        document.getElementById('resultsSummarySection').classList.add('hidden');
        document.getElementById('hostDetailSection').classList.remove('hidden');
        renderHostDetailInfo(host, context);
        renderHostPorts(host, context);
    }
}

function renderHostDetailInfo(host, context) {
    const isMonitor = context === 'monitor';
    const titleEl = document.getElementById(isMonitor ? 'monitorHostDetailTitle' : 'hostDetailTitle');
    const infoEl = document.getElementById(isMonitor ? 'monitorHostDetailInfo' : 'hostDetailInfo');

    const displayName = host.hostname ? `${host.address} (${host.hostname})` : host.address;
    titleEl.textContent = displayName;

    const openCount = host.ports.filter(p => p.state === 'open').length;
    const filteredCount = host.ports.filter(p => p.state === 'filtered').length;
    const closedCount = host.ports.filter(p => p.state === 'closed').length;

    infoEl.innerHTML = `
        <div class="field">
            <div class="field-label">IP Address</div>
            <div class="field-value">${esc(host.address)}</div>
        </div>
        <div class="field">
            <div class="field-label">Hostname</div>
            <div class="field-value">${esc(host.hostname) || '-'}</div>
        </div>
        <div class="field">
            <div class="field-label">OS</div>
            <div class="field-value">${esc(host.os) || '-'}</div>
        </div>
        <div class="field">
            <div class="field-label">Open</div>
            <div class="field-value" style="color:var(--success);font-weight:700">${openCount}</div>
        </div>
        <div class="field">
            <div class="field-label">Filtered</div>
            <div class="field-value" style="color:var(--warning)">${filteredCount}</div>
        </div>
        <div class="field">
            <div class="field-label">Closed</div>
            <div class="field-value" style="color:var(--danger)">${closedCount}</div>
        </div>
    `;
}

function renderHostPorts(host, context) {
    if (!host) return;
    const isMonitor = context === 'monitor';
    const bodyId = isMonitor ? 'monitorHostPortsBody' : 'hostPortsBody';
    const sortCtx = isMonitor ? 'monitorDetail' : 'detail';

    const tbody = document.getElementById(bodyId);
    if (!tbody) return;

    const st = sortState[sortCtx];
    let ports = [...host.ports];

    // Sort
    ports.sort((a, b) => {
        let va = a[st.column] || '';
        let vb = b[st.column] || '';
        if (st.column === 'port') {
            va = parseInt(va) || 0;
            vb = parseInt(vb) || 0;
        }
        if (va < vb) return st.direction === 'asc' ? -1 : 1;
        if (va > vb) return st.direction === 'asc' ? 1 : -1;
        return 0;
    });

    tbody.innerHTML = '';
    if (ports.length === 0) {
        const tr = document.createElement('tr');
        tr.innerHTML = '<td colspan="6" style="color:var(--text-secondary);text-align:center">No ports found</td>';
        tbody.appendChild(tr);
        return;
    }

    for (const p of ports) {
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td>${p.port}</td>
            <td>${esc(p.protocol)}</td>
            <td><span class="state-${p.state}">${p.state}</span></td>
            <td>${esc(p.service) || '-'}</td>
            <td>${esc(p.version) || '-'}</td>
            <td>${esc(p.info) || ''}</td>
        `;
        tbody.appendChild(tr);
    }
}

function backToSummary(context) {
    if (context === 'monitor') {
        monitorCurrentHostDetail = null;
        document.getElementById('monitorHostDetailSection').classList.add('hidden');
        document.getElementById('monitorResultsSummarySection').classList.remove('hidden');
        renderSummary('monitor');
    } else {
        currentHostDetail = null;
        document.getElementById('hostDetailSection').classList.add('hidden');
        document.getElementById('resultsSummarySection').classList.remove('hidden');
        renderSummary('scanner');
    }
}

// ==================== EXPORT ====================

function downloadFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

function exportSummaryJSON(context) {
    const map = context === 'monitor' ? monitorHostMap : hostMap;
    const hosts = Object.values(map);
    const data = hosts.map(h => ({
        host: h.address,
        hostname: h.hostname,
        open_ports: h.ports.filter(p => p.state === 'open').length,
        scanned_range: h.scannedRange,
        status: h.status || 'up',
        ports: h.ports,
    }));
    downloadFile('scan-summary.json', JSON.stringify(data, null, 2), 'application/json');
}

function exportSummaryCSV(context) {
    const map = context === 'monitor' ? monitorHostMap : hostMap;
    const hosts = Object.values(map);
    let csv = 'Host,Hostname,Open Ports,Scanned Range,Status\n';
    for (const h of hosts) {
        const openCount = h.ports.filter(p => p.state === 'open').length;
        csv += `${csvEsc(h.address)},${csvEsc(h.hostname)},${openCount},${csvEsc(h.scannedRange)},${h.status || 'up'}\n`;
    }
    downloadFile('scan-summary.csv', csv, 'text/csv');
}

function exportHostJSON(context) {
    const isMonitor = context === 'monitor';
    const map = isMonitor ? monitorHostMap : hostMap;
    const addr = isMonitor ? monitorCurrentHostDetail : currentHostDetail;
    if (!addr || !map[addr]) return;
    const host = map[addr];
    downloadFile(`host-${host.address}.json`, JSON.stringify(host, null, 2), 'application/json');
}

function exportHostCSV(context) {
    const isMonitor = context === 'monitor';
    const map = isMonitor ? monitorHostMap : hostMap;
    const addr = isMonitor ? monitorCurrentHostDetail : currentHostDetail;
    if (!addr || !map[addr]) return;
    const host = map[addr];
    let csv = 'Port,Protocol,State,Service,Version,Info\n';
    for (const p of host.ports) {
        csv += `${p.port},${csvEsc(p.protocol)},${csvEsc(p.state)},${csvEsc(p.service)},${csvEsc(p.version)},${csvEsc(p.info)}\n`;
    }
    downloadFile(`host-${host.address}.csv`, csv, 'text/csv');
}

function csvEsc(val) {
    if (!val) return '';
    const s = String(val);
    if (s.includes(',') || s.includes('"') || s.includes('\n')) {
        return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
}

// ==================== MONITOR TAB ====================

async function refreshMonitor() {
    const list = document.getElementById('monitorList');
    if (!list) return;

    try {
        const res = await fetch(`${API_BASE}/scans`);
        const scans = await res.json();
        list.innerHTML = '';

        if (scans.length === 0) {
            list.innerHTML = '<div style="color:var(--text-secondary);font-size:13px;padding:20px;text-align:center;">No scans yet. Start a scan from the Scanner tab.</div>';
            return;
        }

        scans.sort((a, b) => {
            const aRunning = a.status === 'running' ? 0 : 1;
            const bRunning = b.status === 'running' ? 0 : 1;
            if (aRunning !== bRunning) return aRunning - bRunning;
            return new Date(b.started_at) - new Date(a.started_at);
        });

        for (const scan of scans) {
            const card = document.createElement('div');
            card.className = 'monitor-card';
            const statusLower = scan.status.toLowerCase();
            const started = new Date(scan.started_at).toLocaleString();

            card.innerHTML = `
                <div class="monitor-card-header">
                    <span class="scan-id">${scan.scan_id.substring(0, 8)}...</span>
                    <span class="status-badge ${statusLower}">${scan.status}</span>
                </div>
                <div class="targets">${esc(scan.targets.join(', '))}</div>
                <div class="meta">
                    <span>Ports: ${esc(scan.ports)}</span>
                    <span>Type: ${esc(scan.scan_type || 'tcp_connect')}</span>
                    <span>Started: ${started}</span>
                </div>
            `;
            card.addEventListener('click', () => openScanDetail(scan.scan_id, scan.status));
            list.appendChild(card);
        }
    } catch (err) {
        list.innerHTML = '<div style="color:var(--danger);">Failed to load scans</div>';
    }
}

async function openScanDetail(scanId, status) {
    monitorDetailScanId = scanId;
    monitorHostMap = {};
    monitorCurrentHostDetail = null;

    const panel = document.getElementById('scanDetailPanel');
    const detailTitle = document.getElementById('detailTitle');
    const detailInfo = document.getElementById('detailInfo');
    const detailEventLog = document.getElementById('detailEventLog');
    const detailStopBtn = document.getElementById('detailStopBtn');

    panel.classList.remove('hidden');
    detailTitle.textContent = 'Scan: ' + scanId.substring(0, 8) + '...';
    detailEventLog.innerHTML = '';

    // Reset monitor sub-views
    document.getElementById('monitorResultsSummarySection').classList.add('hidden');
    document.getElementById('monitorHostDetailSection').classList.add('hidden');

    const statusLower = status.toLowerCase();
    if (statusLower === 'running') {
        detailStopBtn.classList.remove('hidden');
        detailStopBtn.disabled = false;
        detailStopBtn.textContent = 'Stop';
    } else {
        detailStopBtn.classList.add('hidden');
    }

    try {
        const res = await fetch(`${API_BASE}/scans/${scanId}`);
        const data = await res.json();

        const currentStatus = (data.status || status).toString().toLowerCase();

        detailInfo.innerHTML = `
            <div class="field">
                <div class="field-label">Scan ID</div>
                <div class="field-value">${scanId}</div>
            </div>
            <div class="field">
                <div class="field-label">Status</div>
                <div class="field-value"><span class="status-badge ${currentStatus}">${data.status || status}</span></div>
            </div>
            <div class="field">
                <div class="field-label">Targets</div>
                <div class="field-value">${esc((data.targets || data.request?.targets || []).join(', '))}</div>
            </div>
            <div class="field">
                <div class="field-label">Ports</div>
                <div class="field-value">${esc(data.ports || data.request?.ports || '-')}</div>
            </div>
            <div class="field">
                <div class="field-label">Scan Type</div>
                <div class="field-value">${esc(data.scan_type || data.request?.scan_type || '-')}</div>
            </div>
            <div class="field">
                <div class="field-label">Duration</div>
                <div class="field-value">${data.duration_ms ? (data.duration_ms / 1000).toFixed(2) + 's' : 'In progress...'}</div>
            </div>
        `;

        // Show results if scan has host data
        if (data.hosts && data.hosts.length > 0) {
            monitorHostMap = buildHostMapFromResult(data);
            document.getElementById('monitorResultsSummarySection').classList.remove('hidden');
            renderSummary('monitor');
        }

        // If running, connect SSE to show live events
        if (currentStatus === 'running') {
            connectMonitorSSE(scanId);
        }

    } catch (err) {
        detailInfo.innerHTML = `<div style="color:var(--danger)">Failed to load scan: ${err.message}</div>`;
    }
}

function connectMonitorSSE(scanId) {
    if (monitorEventSource) {
        monitorEventSource.close();
        monitorEventSource = null;
    }

    const detailEventLog = document.getElementById('detailEventLog');
    const detailStopBtn = document.getElementById('detailStopBtn');

    monitorEventSource = new EventSource(`${API_BASE}/scans/${scanId}/events`);

    function addMonitorEvent(msg, cls) {
        const div = document.createElement('div');
        div.className = 'event ' + (cls || '');
        const time = new Date().toLocaleTimeString();
        div.textContent = `[${time}] ${msg}`;
        detailEventLog.appendChild(div);
        detailEventLog.scrollTop = detailEventLog.scrollHeight;
    }

    monitorEventSource.addEventListener('host_discovered', (e) => {
        const data = JSON.parse(e.data);
        addMonitorEvent(`Scanning host: ${data.host}`, '');
    });

    monitorEventSource.addEventListener('port_found', (e) => {
        const data = JSON.parse(e.data);
        addMonitorEvent(`${data.port}/${data.protocol} ${data.state} on ${data.host}`, 'port-found');
    });

    monitorEventSource.addEventListener('service_detected', (e) => {
        const data = JSON.parse(e.data);
        addMonitorEvent(`Service: ${data.host}:${data.port} -> ${data.service.name}`, 'service');
    });

    monitorEventSource.addEventListener('progress', (e) => {
        const data = JSON.parse(e.data);
        addMonitorEvent(`Progress: ${Math.round(data.percent)}% (${data.hosts_done}/${data.hosts_total} hosts)`, '');
    });

    monitorEventSource.addEventListener('scan_complete', () => {
        addMonitorEvent('Scan completed', '');
        detailStopBtn.classList.add('hidden');
        monitorEventSource.close();
        monitorEventSource = null;
        setTimeout(() => openScanDetail(scanId, 'completed'), 500);
        refreshMonitor();
    });

    monitorEventSource.addEventListener('scan_cancelled', (e) => {
        const data = JSON.parse(e.data);
        addMonitorEvent(`Scan stopped: ${data.reason}`, 'error');
        detailStopBtn.classList.add('hidden');
        monitorEventSource.close();
        monitorEventSource = null;
        setTimeout(() => openScanDetail(scanId, 'cancelled'), 500);
        refreshMonitor();
    });

    monitorEventSource.addEventListener('done', () => {
        monitorEventSource.close();
        monitorEventSource = null;
    });
}

async function stopFromMonitor() {
    if (!monitorDetailScanId) return;

    const detailStopBtn = document.getElementById('detailStopBtn');
    detailStopBtn.disabled = true;
    detailStopBtn.textContent = 'Stopping...';

    try {
        await fetch(`${API_BASE}/scans/${monitorDetailScanId}`, { method: 'DELETE' });
    } catch (err) {
        console.error('Failed to stop scan:', err);
    }
}

function closeDetail() {
    document.getElementById('scanDetailPanel').classList.add('hidden');
    if (monitorEventSource) {
        monitorEventSource.close();
        monitorEventSource = null;
    }
    monitorDetailScanId = null;
    monitorCurrentHostDetail = null;
}

// ==================== UTILS ====================

function esc(text) {
    if (!text) return '';
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// ==================== NETWORK TAB ====================

async function loadNetworkInfo() {
    const dashboard = document.getElementById('networkDashboard');
    if (!dashboard) return;
    dashboard.innerHTML = '<div style="color:var(--text-secondary);font-size:13px;padding:20px;text-align:center;">Loading network information...</div>';

    try {
        const res = await fetch(`${API_BASE}/network/info`);
        if (!res.ok) throw new Error('Failed to fetch network info');
        const data = await res.json();
        renderNetworkDashboard(data);
    } catch (err) {
        dashboard.innerHTML = `<div style="color:var(--danger);padding:20px;text-align:center;">Failed to load network info: ${esc(err.message)}</div>`;
    }
}

// ==================== NETWORK TOOLS ====================

async function runPing() {
    const target = document.getElementById('pingTarget').value.trim();
    if (!target) { alert('Enter a target'); return; }
    const count = parseInt(document.getElementById('pingCount').value) || 4;
    const btn = document.getElementById('pingBtn');
    const resultDiv = document.getElementById('pingResult');

    btn.disabled = true;
    btn.textContent = 'Pinging...';
    resultDiv.classList.remove('hidden');
    resultDiv.innerHTML = '<span style="color:var(--text-secondary)">Running ping...</span>';

    try {
        const res = await fetch(`${API_BASE}/network/ping`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target, count }),
        });
        if (!res.ok) {
            const err = await res.json();
            resultDiv.innerHTML = `<span class="tool-error">${esc(err.error || 'Request failed')}</span>`;
            return;
        }
        const data = await res.json();
        let html = '';
        if (data.results.length > 0) {
            html += '<table><thead><tr><th>Seq</th><th>TTL</th><th>Time (ms)</th></tr></thead><tbody>';
            for (const r of data.results) {
                html += `<tr><td>${r.seq}</td><td>${r.ttl}</td><td>${r.time_ms}</td></tr>`;
            }
            html += '</tbody></table>';
        }
        html += `<div class="tool-stats">
            <div class="tool-stat"><span class="tool-stat-label">Sent</span><span class="tool-stat-value">${data.stats.sent}</span></div>
            <div class="tool-stat"><span class="tool-stat-label">Received</span><span class="tool-stat-value">${data.stats.received}</span></div>
            <div class="tool-stat"><span class="tool-stat-label">Lost</span><span class="tool-stat-value">${data.stats.lost}</span></div>
            <div class="tool-stat"><span class="tool-stat-label">Min</span><span class="tool-stat-value">${data.stats.min_ms.toFixed(1)} ms</span></div>
            <div class="tool-stat"><span class="tool-stat-label">Avg</span><span class="tool-stat-value">${data.stats.avg_ms.toFixed(1)} ms</span></div>
            <div class="tool-stat"><span class="tool-stat-label">Max</span><span class="tool-stat-value">${data.stats.max_ms.toFixed(1)} ms</span></div>
        </div>`;
        if (data.resolved_ip) {
            html = `<div style="margin-bottom:8px;color:var(--text-secondary);">Resolved: <span style="color:var(--text-primary)">${esc(data.resolved_ip)}</span></div>` + html;
        }
        html += renderRawToggle('ping', data.raw_output);
        resultDiv.innerHTML = html;
    } catch (err) {
        resultDiv.innerHTML = `<span class="tool-error">Error: ${esc(err.message)}</span>`;
    } finally {
        btn.disabled = false;
        btn.textContent = 'Run Ping';
    }
}

async function runDnsResolve() {
    const hostname = document.getElementById('dnsHostname').value.trim();
    if (!hostname) { alert('Enter a hostname'); return; }
    const btn = document.getElementById('dnsBtn');
    const resultDiv = document.getElementById('dnsResult');

    btn.disabled = true;
    btn.textContent = 'Resolving...';
    resultDiv.classList.remove('hidden');
    resultDiv.innerHTML = '<span style="color:var(--text-secondary)">Resolving...</span>';

    try {
        const res = await fetch(`${API_BASE}/network/dns`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ hostname }),
        });
        if (!res.ok) {
            const err = await res.json();
            resultDiv.innerHTML = `<span class="tool-error">${esc(err.error || 'Request failed')}</span>`;
            return;
        }
        const data = await res.json();
        let html = '';
        if (data.addresses.length > 0) {
            html += '<table><thead><tr><th>IP Address</th><th>Version</th></tr></thead><tbody>';
            for (const a of data.addresses) {
                html += `<tr><td>${esc(a.ip)}</td><td>${esc(a.version)}</td></tr>`;
            }
            html += '</tbody></table>';
        } else {
            html = '<span style="color:var(--text-secondary)">No addresses found</span>';
        }
        html += renderRawToggle('dns', data.raw_output);
        resultDiv.innerHTML = html;
    } catch (err) {
        resultDiv.innerHTML = `<span class="tool-error">Error: ${esc(err.message)}</span>`;
    } finally {
        btn.disabled = false;
        btn.textContent = 'Resolve';
    }
}

async function runTraceroute() {
    const target = document.getElementById('traceTarget').value.trim();
    if (!target) { alert('Enter a target'); return; }
    const max_hops = parseInt(document.getElementById('traceMaxHops').value) || 30;
    const btn = document.getElementById('traceBtn');
    const resultDiv = document.getElementById('traceResult');

    btn.disabled = true;
    btn.textContent = 'Tracing...';
    resultDiv.classList.remove('hidden');
    resultDiv.innerHTML = '<span style="color:var(--text-secondary)">Running traceroute (this may take a while)...</span>';

    try {
        const res = await fetch(`${API_BASE}/network/traceroute`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target, max_hops }),
        });
        if (!res.ok) {
            const err = await res.json();
            resultDiv.innerHTML = `<span class="tool-error">${esc(err.error || 'Request failed')}</span>`;
            return;
        }
        const data = await res.json();
        let html = '';
        if (data.hops.length > 0) {
            html += '<table><thead><tr><th>Hop</th><th>IP</th><th>RTT</th></tr></thead><tbody>';
            for (const h of data.hops) {
                const rttStr = h.rtt_ms.map(r => r < 0 ? '*' : r + ' ms').join(', ') || '*';
                html += `<tr><td>${h.hop}</td><td>${esc(h.ip) || '*'}</td><td>${rttStr}</td></tr>`;
            }
            html += '</tbody></table>';
        } else {
            html = '<span style="color:var(--text-secondary)">No hops recorded</span>';
        }
        html += renderRawToggle('trace', data.raw_output);
        resultDiv.innerHTML = html;
    } catch (err) {
        resultDiv.innerHTML = `<span class="tool-error">Error: ${esc(err.message)}</span>`;
    } finally {
        btn.disabled = false;
        btn.textContent = 'Trace';
    }
}

async function runSpeedTest() {
    const btn = document.getElementById('speedBtn');
    const resultDiv = document.getElementById('speedResult');

    btn.disabled = true;
    btn.textContent = 'Testing...';
    resultDiv.classList.remove('hidden');
    resultDiv.innerHTML = '<span style="color:var(--text-secondary)">Downloading test file from Cloudflare...</span>';

    try {
        const res = await fetch(`${API_BASE}/network/speedtest`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: '{}',
        });
        const data = await res.json();
        let html = `
            <div class="speed-big">${esc(data.download_speed)}</div>
            <div class="tool-stats">
                <div class="tool-stat"><span class="tool-stat-label">File Size</span><span class="tool-stat-value">${esc(data.test_file_size)}</span></div>
                <div class="tool-stat"><span class="tool-stat-label">Duration</span><span class="tool-stat-value">${(data.duration_ms / 1000).toFixed(2)}s</span></div>
                <div class="tool-stat"><span class="tool-stat-label">Server</span><span class="tool-stat-value">${esc(data.server)}</span></div>
                <div class="tool-stat"><span class="tool-stat-label">Upload</span><span class="tool-stat-value">${esc(data.upload_speed)}</span></div>
            </div>
        `;
        html += renderRawToggle('speed', data.raw_output);
        resultDiv.innerHTML = html;
    } catch (err) {
        resultDiv.innerHTML = `<span class="tool-error">Error: ${esc(err.message)}</span>`;
    } finally {
        btn.disabled = false;
        btn.textContent = 'Run Speed Test';
    }
}

let rawToggleId = 0;
function renderRawToggle(prefix, rawOutput) {
    if (!rawOutput) return '';
    const id = prefix + '_raw_' + (++rawToggleId);
    return `<button class="tool-raw-toggle" onclick="document.getElementById('${id}').classList.toggle('hidden')">Toggle Raw Output</button>
        <div id="${id}" class="tool-raw hidden">${esc(rawOutput)}</div>`;
}

// ==================== AI AGENT TAB ====================

let chatHistory = [];        // [{role, content}] – simple text history for the server
let chatStreaming = false;    // Prevent concurrent sends

// Backend → default model map
const BACKEND_DEFAULTS = {
    claude:      'claude-sonnet-4-6',
    openrouter:  'anthropic/claude-3.5-sonnet',
    ollama:      'llama3.1',
};

// Load agent config from server when the tab is first shown
async function loadAgentConfig() {
    try {
        const res = await fetch(`${API_BASE}/agent/config`);
        if (!res.ok) return;
        const cfg = await res.json();

        document.getElementById('agentBackend').value = cfg.backend || 'claude';
        document.getElementById('agentModel').value = cfg.model || '';
        document.getElementById('agentOllamaUrl').value = cfg.ollama_url || 'http://localhost:11434';
        // Never pre-fill the key field; just hint if one is set
        setApiKeyStatus(cfg.api_key_set);
        if (cfg.tool_mode) {
            document.getElementById('agentToolMode').value = cfg.tool_mode;
        }

        onBackendChange();   // Show/hide correct field
    } catch (_) {
        // silently ignore – server may not have the endpoint yet
    }
}

function setApiKeyStatus(saved) {
    const badge = document.getElementById('apiKeyStatus');
    if (!badge) return;
    if (saved) {
        badge.classList.remove('hidden');
    } else {
        badge.classList.add('hidden');
    }
}

// Show API key or Ollama URL depending on backend selection
function onBackendChange() {
    const backend = document.getElementById('agentBackend').value;
    const apiKeyGroup   = document.getElementById('apiKeyGroup');
    const ollamaUrlGroup = document.getElementById('ollamaUrlGroup');

    if (backend === 'ollama') {
        apiKeyGroup.classList.add('hidden');
        ollamaUrlGroup.classList.remove('hidden');
    } else {
        apiKeyGroup.classList.remove('hidden');
        ollamaUrlGroup.classList.add('hidden');
    }

    // Suggest a sensible default model
    const modelInput = document.getElementById('agentModel');
    if (!modelInput.value || Object.values(BACKEND_DEFAULTS).includes(modelInput.value)) {
        modelInput.value = BACKEND_DEFAULTS[backend] || '';
    }

    // Auto-suggest tool mode: non-API backends default to prompt mode
    const toolModeSelect = document.getElementById('agentToolMode');
    if (backend === 'ollama') {
        toolModeSelect.value = 'prompt';
    } else if (backend === 'claude') {
        toolModeSelect.value = 'native';
    }
    // Leave openrouter as-is — user may have a capable model already chosen
}

async function saveAgentConfig() {
    const backend   = document.getElementById('agentBackend').value;
    const model     = document.getElementById('agentModel').value.trim();
    const apiKey    = document.getElementById('agentApiKey').value.trim();
    const ollamaUrl = document.getElementById('agentOllamaUrl').value.trim();
    const status    = document.getElementById('agentConfigStatus');

    const toolMode = document.getElementById('agentToolMode').value;
    const body = { backend, model, tool_mode: toolMode };
    if (apiKey)    body.api_key    = apiKey;
    if (ollamaUrl) body.ollama_url = ollamaUrl;

    try {
        const res = await fetch(`${API_BASE}/agent/config`, {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify(body),
        });
        if (res.ok) {
            status.textContent = '✓ Saved';
            status.style.color = 'var(--success)';
            // Clear key field after save
            document.getElementById('agentApiKey').value = '';
            setApiKeyStatus(true);
        } else {
            status.textContent = '✗ Failed';
            status.style.color = 'var(--danger)';
        }
    } catch (e) {
        status.textContent = '✗ ' + e.message;
        status.style.color = 'var(--danger)';
    }

    setTimeout(() => { status.textContent = ''; }, 3000);
}

function toggleAgentConfig() {
    const panel = document.getElementById('agentConfigPanel');
    const btn   = event.target;
    if (panel.classList.toggle('hidden')) {
        btn.textContent = 'Show';
    } else {
        btn.textContent = 'Hide';
    }
}

// ─── Chat ─────────────────────────────────────────────────────────────────────

function clearChat() {
    chatHistory = [];
    clearAttachments();
    const box = document.getElementById('chatMessages');
    box.innerHTML = `
        <div class="chat-message assistant-msg">
            <div class="chat-avatar">AI</div>
            <div class="chat-bubble">
                <div class="chat-text">Chat cleared. How can I help you?</div>
            </div>
        </div>`;
}

function onChatKeyDown(e) {
    // Send on Enter (without Shift)
    if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendChatMessage();
    }
}

async function sendChatMessage() {
    if (chatStreaming) return;

    const inputEl = document.getElementById('chatInput');
    const sendBtn  = document.getElementById('chatSendBtn');
    const text = inputEl.value.trim();
    if (!text && attachedFiles.length === 0) return;

    // Build message: embed file contents as context before user text
    let fullText = text;
    if (attachedFiles.length > 0) {
        const fileContext = attachedFiles.map(f => {
            const ext = f.name.split('.').pop().toLowerCase();
            const lang = { json:'json', csv:'csv', xml:'xml', log:'', crn:'', gcrn:'' }[ext] || '';
            return `[Attached: ${f.name} (${formatBytes(f.size)})]\n\`\`\`${lang}\n${f.content.slice(0, 32000)}\n\`\`\``;
        }).join('\n\n');
        fullText = text ? `${fileContext}\n\nUser question: ${text}` : fileContext;
    }

    // Append to history and UI
    chatHistory.push({ role: 'user', content: fullText });
    appendUserBubble(text || '(files attached — see below)', attachedFiles.map(f => f.name));
    clearAttachments();
    inputEl.value = '';
    inputEl.style.height = '';
    chatStreaming = true;
    sendBtn.disabled = true;
    sendBtn.textContent = '...';

    // Create AI message placeholder
    const aiEl = appendAssistantPlaceholder();

    try {
        const response = await fetch(`${API_BASE}/agent/chat`, {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify({ history: chatHistory }),
        });

        if (!response.ok) {
            const errText = await response.text();
            aiEl.setError('Server error: ' + errText);
            return;
        }

        // Parse SSE stream from fetch (EventSource only supports GET)
        const reader  = response.body.getReader();
        const decoder = new TextDecoder();
        let   buffer  = '';

        while (true) {
            const { done, value } = await reader.read();
            if (done) break;

            buffer += decoder.decode(value, { stream: true });

            // Split on blank lines (SSE event boundaries)
            const parts = buffer.split('\n\n');
            buffer = parts.pop();   // Keep the incomplete last chunk

            for (const part of parts) {
                let eventType = 'message';
                let eventData = '';

                for (const line of part.split('\n')) {
                    if (line.startsWith('event: ')) {
                        eventType = line.slice(7).trim();
                    } else if (line.startsWith('data: ')) {
                        eventData = line.slice(6).trim();
                    }
                }

                if (eventType && eventData) {
                    handleChatEvent(eventType, eventData, aiEl);
                }
            }
        }
    } catch (err) {
        aiEl.setError(err.message);
    } finally {
        chatStreaming = false;
        sendBtn.disabled = false;
        sendBtn.textContent = 'Send';
    }
}

function handleChatEvent(type, data, aiEl) {
    let parsed = {};
    try { parsed = JSON.parse(data); } catch (_) {}

    switch (type) {
        case 'thinking':
            aiEl.setThinking(true);
            break;

        case 'tool_call':
            aiEl.addToolCall(parsed.name || '', parsed.args || {});
            break;

        case 'tool_result':
            aiEl.addToolResult(parsed.name || '', parsed.content || '');
            break;

        case 'text':
            aiEl.setThinking(false);
            aiEl.setText(parsed.content || '');
            chatHistory.push({ role: 'assistant', content: parsed.content || '' });
            break;

        case 'error':
            aiEl.setThinking(false);
            aiEl.setError(parsed.message || 'Unknown error');
            break;

        case 'done':
            aiEl.setThinking(false);
            break;
    }
}

// ─── DOM helpers ──────────────────────────────────────────────────────────────

function appendUserBubble(text, fileNames) {
    const box = document.getElementById('chatMessages');
    const div = document.createElement('div');
    div.className = 'chat-message user-msg';

    let fileChips = '';
    if (fileNames && fileNames.length > 0) {
        fileChips = `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:6px;justify-content:flex-end">` +
            fileNames.map(n => `<span class="file-chip" style="border-radius:6px;font-size:11px"><span class="file-chip-icon">📄</span><span class="file-chip-name">${esc(n)}</span></span>`).join('') +
            `</div>`;
    }

    div.innerHTML = `
        <div class="chat-avatar">You</div>
        <div class="chat-bubble">
            ${fileChips}
            ${text ? `<div class="chat-text">${esc(text).replace(/\n/g,'<br>')}</div>` : ''}
        </div>`;
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
}

/**
 * Creates a streaming AI message element.
 * Returns a controller object: { setThinking, addToolCall, addToolResult, setText, setError }
 */
function appendAssistantPlaceholder() {
    const box = document.getElementById('chatMessages');

    const wrapper = document.createElement('div');
    wrapper.className = 'chat-message assistant-msg';

    const avatar = document.createElement('div');
    avatar.className = 'chat-avatar';
    avatar.textContent = 'AI';

    const bubble = document.createElement('div');
    bubble.className = 'chat-bubble';

    // Thinking spinner (shown initially)
    const spinner = document.createElement('div');
    spinner.className = 'chat-spinner';
    spinner.innerHTML = '<span class="spinner-dot"></span><span class="spinner-dot"></span><span class="spinner-dot"></span>';
    bubble.appendChild(spinner);

    wrapper.appendChild(avatar);
    wrapper.appendChild(bubble);
    box.appendChild(wrapper);
    box.scrollTop = box.scrollHeight;

    function scrollToBottom() {
        box.scrollTop = box.scrollHeight;
    }

    return {
        setThinking(on) {
            spinner.style.display = on ? 'flex' : 'none';
            scrollToBottom();
        },

        addToolCall(name, args) {
            const div = document.createElement('div');
            div.className = 'chat-tool-call';
            const argsStr = typeof args === 'object' ? JSON.stringify(args) : String(args);
            div.innerHTML = `
                <span class="tool-call-icon">⚙</span>
                <span class="tool-call-name">${esc(name)}</span>
                <span class="tool-call-args">${esc(argsStr)}</span>`;
            bubble.insertBefore(div, spinner);
            scrollToBottom();
        },

        addToolResult(name, content) {
            const div = document.createElement('div');
            div.className = 'chat-tool-result';
            const preview = content.length > 280
                ? content.substring(0, 280) + '…'
                : content;
            div.innerHTML = `
                <span class="tool-result-arrow">↳</span>
                <span>${esc(preview)}</span>`;
            bubble.insertBefore(div, spinner);
            scrollToBottom();
        },

        setText(text) {
            spinner.remove();
            const div = document.createElement('div');
            div.className = 'chat-text';
            div.innerHTML = renderMarkdown(text);
            bubble.appendChild(div);
            scrollToBottom();
        },

        setError(msg) {
            spinner.remove();
            const div = document.createElement('div');
            div.className = 'chat-error-text';
            div.textContent = 'Error: ' + msg;
            bubble.appendChild(div);
            scrollToBottom();
        },
    };
}

// ==================== NETWORK DASHBOARD ====================

function renderNetworkDashboard(data) {
    const dashboard = document.getElementById('networkDashboard');
    if (!dashboard) return;

    // System overview card
    let html = `
        <div class="network-overview">
            <div class="field">
                <div class="field-label">Hostname</div>
                <div class="field-value">${esc(data.hostname)}</div>
            </div>
            <div class="field">
                <div class="field-label">Public IP</div>
                <div class="field-value">${esc(data.public_ip)}</div>
            </div>
            <div class="field">
                <div class="field-label">Default Gateway</div>
                <div class="field-value">${esc(data.default_gateway) || '-'}</div>
            </div>
            <div class="field">
                <div class="field-label">DNS Servers</div>
                <div class="field-value">${data.dns_servers.length > 0 ? data.dns_servers.map(s => esc(s)).join(', ') : '-'}</div>
            </div>
        </div>
        <h3 style="margin-bottom:12px;">Interfaces (${data.interfaces.length})</h3>
        <div class="network-grid">
    `;

    for (const iface of data.interfaces) {
        const statusClass = iface.is_up ? 'net-status-up' : 'net-status-down';
        const statusText = iface.is_up ? 'UP' : 'DOWN';

        let ipTags = '';
        if (iface.ips.length > 0) {
            ipTags = '<div class="ip-tags">';
            for (const ip of iface.ips) {
                ipTags += `<span class="ip-tag"><span class="ip-version">${esc(ip.version)}</span> ${esc(ip.address)}/${ip.prefix}</span>`;
            }
            ipTags += '</div>';
        } else {
            ipTags = '<span style="color:var(--text-secondary)">No addresses</span>';
        }

        html += `
            <div class="net-card">
                <div class="net-card-header">
                    <span class="iface-name">${esc(iface.name)}</span>
                    <div style="display:flex;gap:6px;align-items:center;">
                        ${iface.interface_type && iface.interface_type !== 'Unknown' ? `<span class="net-type-badge">${esc(iface.interface_type)}</span>` : ''}
                        <span class="${statusClass}">${statusText}</span>
                    </div>
                </div>
                <div class="net-field-grid">
                    <span class="net-label">MAC</span>
                    <span class="net-value">${esc(iface.mac)}</span>
                    <span class="net-label">IPs</span>
                    <span class="net-value">${ipTags}</span>
                    ${iface.gateway ? `<span class="net-label">Gateway</span><span class="net-value">${esc(iface.gateway)}</span>` : ''}
                    ${iface.speed ? `<span class="net-label">Speed</span><span class="net-value">${esc(iface.speed)}</span>` : ''}
                </div>
            </div>
        `;
    }

    html += '</div>';
    dashboard.innerHTML = html;
}

// ==================== TLS CERTIFICATE INSPECTOR ====================

async function runCertCheck() {
    const host = document.getElementById('certHost').value.trim();
    if (!host) { alert('Enter a host'); return; }
    const port = parseInt(document.getElementById('certPort').value) || 443;
    const btn = document.getElementById('certBtn');
    const resultDiv = document.getElementById('certResult');

    btn.disabled = true;
    btn.textContent = 'Connecting…';
    resultDiv.classList.remove('hidden');
    resultDiv.innerHTML = '<span style="color:var(--text-secondary)">Performing TLS handshake…</span>';

    try {
        const res = await fetch(`${API_BASE}/network/cert`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ host, port }),
        });
        const data = await res.json();
        if (!res.ok) {
            resultDiv.innerHTML = `<span class="tool-error">${esc(data.error || 'Request failed')}</span>`;
            return;
        }
        resultDiv.innerHTML = renderCertChain(data);
    } catch (err) {
        resultDiv.innerHTML = `<span class="tool-error">Error: ${esc(err.message)}</span>`;
    } finally {
        btn.disabled = false;
        btn.textContent = 'Inspect Certificate';
    }
}

function renderCertChain(data) {
    let html = `<div class="cert-chain-header">
        <span class="cert-chain-label">${esc(data.host)}:${data.port}</span>
        <span class="cert-chain-depth">${data.chain_depth} certificate${data.chain_depth !== 1 ? 's' : ''} in chain</span>
    </div>`;

    for (const cert of data.chain) {
        html += renderCertCard(cert);
    }
    return html;
}

function renderCertCard(cert) {
    // Validity color
    let validityClass = 'cert-valid';
    let validityIcon = '✓';
    let validityText = `Valid — ${cert.days_remaining} days remaining`;
    if (cert.is_expired) {
        validityClass = 'cert-expired';
        validityIcon = '✗';
        validityText = 'EXPIRED';
    } else if (cert.is_expiring_soon) {
        validityClass = 'cert-expiring';
        validityIcon = '⚠';
        validityText = `Expiring soon — ${cert.days_remaining} days remaining`;
    }

    // Warning from verification failure (embedded in key_usages by the server)
    let verifyWarn = '';
    const warnIdx = cert.key_usages.findIndex(u => u.startsWith('⚠'));
    let keyUsages = [...cert.key_usages];
    if (warnIdx >= 0) {
        verifyWarn = `<div class="cert-verify-warn">${esc(keyUsages.splice(warnIdx, 1)[0])}</div>`;
    }

    const label = cert.is_leaf ? '🔒 Leaf Certificate (End-Entity)' :
                  cert.is_ca   ? '🏛 CA Certificate' :
                                 `Intermediate Certificate (pos ${cert.position})`;

    const uid = `cert-pem-${cert.position}`;

    return `
    <div class="cert-card">
        <div class="cert-card-header">
            <span class="cert-label">${label}</span>
            <span class="${validityClass}">${validityIcon} ${validityText}</span>
        </div>
        ${verifyWarn}
        <div class="cert-grid">
            <div class="cert-section">
                <div class="cert-section-title">Subject</div>
                ${certRow('Common Name', cert.subject_cn || '—')}
                ${certRow('Organization', cert.subject_o || '—')}
                ${certRow('Org. Unit', cert.subject_ou || '—')}
                ${certRow('Country', cert.subject_c || '—')}
            </div>
            <div class="cert-section">
                <div class="cert-section-title">Issuer</div>
                ${certRow('Common Name', cert.issuer_cn || '—')}
                ${certRow('Organization', cert.issuer_o || '—')}
            </div>
            <div class="cert-section">
                <div class="cert-section-title">Validity</div>
                ${certRow('Not Before', cert.not_before)}
                ${certRow('Not After', cert.not_after)}
            </div>
            <div class="cert-section">
                <div class="cert-section-title">Technical</div>
                ${certRow('Version', `v${cert.version}`)}
                ${certRow('Serial', cert.serial)}
                ${certRow('Signature', cert.sig_algorithm)}
                ${certRow('Public Key', cert.public_key_bits ? `${cert.public_key_algo} ${cert.public_key_bits}-bit` : cert.public_key_algo)}
            </div>
        </div>

        ${cert.sans.length > 0 ? `
        <div class="cert-sans-block">
            <div class="cert-section-title">Subject Alternative Names (${cert.sans.length})</div>
            <div class="cert-sans-list">${cert.sans.map(s => `<span class="cert-san">${esc(s)}</span>`).join('')}</div>
        </div>` : ''}

        ${keyUsages.length > 0 || cert.extended_key_usages.length > 0 ? `
        <div class="cert-usage-block">
            ${keyUsages.length > 0 ? `<div class="cert-section-title">Key Usage</div>
            <div style="margin-bottom:6px">${keyUsages.map(u => `<span class="cert-badge">${esc(u)}</span>`).join(' ')}</div>` : ''}
            ${cert.extended_key_usages.length > 0 ? `<div class="cert-section-title">Extended Key Usage</div>
            <div>${cert.extended_key_usages.map(u => `<span class="cert-badge cert-badge-dim">${esc(u)}</span>`).join(' ')}</div>` : ''}
        </div>` : ''}

        <div class="cert-fingerprints">
            <div class="cert-section-title">Fingerprints</div>
            ${certRow('SHA-256', cert.sha256, true)}
            ${certRow('SHA-1', cert.sha1, true)}
        </div>

        <div style="margin-top:10px">
            <button class="tool-raw-toggle" onclick="document.getElementById('${uid}').classList.toggle('hidden')">
                Toggle PEM
            </button>
            <div id="${uid}" class="tool-raw hidden" style="font-size:11px;word-break:break-all">${esc(cert.pem)}</div>
        </div>
    </div>`;
}

function certRow(label, value, mono) {
    return `<div class="cert-row">
        <span class="cert-row-label">${label}</span>
        <span class="cert-row-value${mono ? ' cert-mono' : ''}">${esc(value)}</span>
    </div>`;
}

// ==================== FILE ATTACHMENTS ====================

/** @type {{ name: string, size: number, content: string }[]} */
let attachedFiles = [];

function handleFileInputChange(e) {
    addFiles(e.target.files);
    e.target.value = ''; // Allow re-selecting the same file
}

function addFiles(fileList) {
    const allowed = /\.(json|csv|txt|log|xml|crn|gcrn)$/i;
    for (const file of fileList) {
        if (!allowed.test(file.name)) {
            alert(`Unsupported file type: ${file.name}\nSupported: .json .csv .txt .log .xml .crn .gcrn`);
            continue;
        }
        if (file.size > 2 * 1024 * 1024) {
            alert(`File too large: ${file.name} (max 2 MB)`);
            continue;
        }
        const reader = new FileReader();
        reader.onload = (ev) => {
            attachedFiles.push({ name: file.name, size: file.size, content: ev.target.result });
            renderFileChips();
        };
        reader.readAsText(file);
    }
}

function clearAttachments() {
    attachedFiles = [];
    renderFileChips();
}

function removeFile(idx) {
    attachedFiles.splice(idx, 1);
    renderFileChips();
}

function renderFileChips() {
    const zone  = document.getElementById('fileAttachmentZone');
    const chips = document.getElementById('fileChipList');
    if (!zone || !chips) return;

    if (attachedFiles.length === 0) {
        zone.classList.add('hidden');
        chips.innerHTML = '';
        return;
    }

    zone.classList.remove('hidden');
    chips.innerHTML = attachedFiles.map((f, i) => `
        <div class="file-chip">
            <span class="file-chip-icon">📄</span>
            <span class="file-chip-name" title="${esc(f.name)}">${esc(f.name)}</span>
            <span class="file-chip-size">${formatBytes(f.size)}</span>
            <button class="file-chip-remove" onclick="removeFile(${i})" title="Remove">×</button>
        </div>
    `).join('');
}

function formatBytes(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
}

// ── Drag & Drop ────────────────────────────────────────────────

let dragDepth = 0;

function onChatDragOver(e) {
    e.preventDefault();
    dragDepth++;
    document.getElementById('fileDropOverlay')?.classList.remove('hidden');
}

function onChatDragLeave(e) {
    dragDepth--;
    if (dragDepth <= 0) {
        dragDepth = 0;
        document.getElementById('fileDropOverlay')?.classList.add('hidden');
    }
}

function onChatDrop(e) {
    e.preventDefault();
    dragDepth = 0;
    document.getElementById('fileDropOverlay')?.classList.add('hidden');
    if (e.dataTransfer?.files?.length > 0) {
        addFiles(e.dataTransfer.files);
    }
}

// ==================== MARKDOWN RENDERER ====================

/**
 * Very small Markdown → HTML renderer for chat bubbles.
 * Supports: fenced code blocks, inline code, bold, italic,
 *           unordered lists, numbered lists, headings, line breaks.
 */
function renderMarkdown(text) {
    if (!text) return '';

    // 1. Escape HTML first so user-supplied content is safe
    let out = text
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');

    // 2. Fenced code blocks  ```lang\n…\n```
    out = out.replace(/```(\w*)\n?([\s\S]*?)```/g, (_, lang, code) => {
        const l = lang ? ` class="language-${esc(lang)}"` : '';
        return `<pre><code${l}>${code.trimEnd()}</code></pre>`;
    });

    // 3. Inline code `…`
    out = out.replace(/`([^`\n]+)`/g, '<code>$1</code>');

    // 4. Bold **text** or __text__
    out = out.replace(/\*\*(.+?)\*\*|__(.+?)__/g, '<strong>$1$2</strong>');

    // 5. Italic *text* or _text_
    out = out.replace(/(?<!\*)\*([^*\n]+)\*(?!\*)|(?<!_)_([^_\n]+)_(?!_)/g, '<em>$1$2</em>');

    // 6. Process lines for headings, lists, paragraphs
    const lines = out.split('\n');
    const result = [];
    let inUl = false, inOl = false;

    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];

        // Headings
        if (/^### /.test(line))      { closeList(); result.push(`<h3>${line.slice(4)}</h3>`); continue; }
        if (/^## /.test(line))       { closeList(); result.push(`<h2>${line.slice(3)}</h2>`); continue; }
        if (/^# /.test(line))        { closeList(); result.push(`<h1>${line.slice(2)}</h1>`); continue; }

        // Unordered list
        if (/^[-*+] /.test(line)) {
            if (inOl) { result.push('</ol>'); inOl = false; }
            if (!inUl) { result.push('<ul>'); inUl = true; }
            result.push(`<li>${line.slice(2)}</li>`);
            continue;
        }

        // Ordered list
        if (/^\d+\. /.test(line)) {
            if (inUl) { result.push('</ul>'); inUl = false; }
            if (!inOl) { result.push('<ol>'); inOl = true; }
            result.push(`<li>${line.replace(/^\d+\. /, '')}</li>`);
            continue;
        }

        closeList();

        // Empty line = paragraph break
        if (line.trim() === '') { result.push('<br>'); continue; }

        result.push(line);
    }

    closeList();

    return result.join('\n');

    function closeList() {
        if (inUl) { result.push('</ul>'); inUl = false; }
        if (inOl) { result.push('</ol>'); inOl = false; }
    }
}

// ==================== TEXTAREA AUTO-RESIZE ====================

function autoResizeTextarea(el) {
    el.style.height = 'auto';
    el.style.height = Math.min(el.scrollHeight, 160) + 'px';
}

// ==================== NETWORK DEVICE DISCOVERY ====================

function onSubnetSelectChange() {
    const sel   = document.getElementById('discoverSubnetSelect');
    const input = document.getElementById('discoverSubnet');
    if (sel.value) input.value = sel.value;
}

async function runDeviceDiscovery() {
    const btn       = document.getElementById('discoverBtn');
    const resultDiv = document.getElementById('discoverResult');
    const subnetVal = (document.getElementById('discoverSubnet').value || '').trim();

    btn.disabled    = true;
    btn.textContent = 'Scanning…';
    resultDiv.classList.remove('hidden');
    resultDiv.innerHTML = `
        <div class="discover-scanning">
            <div class="discover-pulse"></div>
            <span>Pinging subnet${subnetVal ? ' ' + subnetVal + '.0/24' : ''} and reading ARP table — this takes a few seconds…</span>
        </div>`;

    try {
        const url  = subnetVal
            ? `${API_BASE}/network/discover?subnet=${encodeURIComponent(subnetVal)}`
            : `${API_BASE}/network/discover`;
        const res  = await fetch(url);
        const data = await res.json();

        // Populate subnet dropdown with server-detected options
        populateSubnetDropdown(data.available_subnets || [], data.subnet);

        // Pre-fill the text input with the scanned subnet
        if (data.subnet && data.subnet !== 'unknown') {
            const base = data.subnet.replace(/\.0\/24$/, '');
            if (!subnetVal) {
                document.getElementById('discoverSubnet').value = base;
            }
        }

        resultDiv.innerHTML = renderDeviceGrid(data);
    } catch (err) {
        resultDiv.innerHTML = `<span class="tool-error">Error: ${esc(err.message)}</span>`;
    } finally {
        btn.disabled    = false;
        btn.textContent = 'Scan Network';
    }
}

function populateSubnetDropdown(subnets, activeSubnet) {
    const sel = document.getElementById('discoverSubnetSelect');
    if (!sel || !subnets.length) return;

    // Keep "Auto-detect" option, rebuild the rest
    while (sel.options.length > 1) sel.remove(1);

    const active = activeSubnet ? activeSubnet.replace(/\.0\/24$/, '') : '';
    for (const s of subnets) {
        const opt = document.createElement('option');
        opt.value       = s;
        opt.textContent = s + '.0/24';
        if (s === active) opt.selected = true;
        sel.appendChild(opt);
    }
}

function renderDeviceGrid(data) {
    if (!data.devices || data.devices.length === 0) {
        return `<div class="discover-empty">No devices found on <code>${esc(data.subnet)}</code>.</div>`;
    }

    const statsHtml = `
        <div class="discover-stats">
            <span class="discover-stat"><span class="discover-stat-label">Subnet</span>${esc(data.subnet)}</span>
            <span class="discover-stat"><span class="discover-stat-label">Devices</span>${data.total_found}</span>
            <span class="discover-stat"><span class="discover-stat-label">Scan time</span>${(data.scan_duration_ms / 1000).toFixed(1)} s</span>
            <span class="discover-stat"><span class="discover-stat-label">Local IP</span>${esc(data.local_ip)}</span>
        </div>`;

    const cardsHtml = data.devices.map(dev => {
        // Pick an icon based on role / vendor
        let icon = '💻';
        const v  = (dev.vendor || '').toLowerCase();
        if (dev.is_gateway)                              icon = '🌐';
        else if (v.includes('raspberry'))                icon = '🍓';
        else if (v.includes('apple'))                    icon = '🍎';
        else if (v.includes('vmware') || v.includes('virtualbox')) icon = '🖥';
        else if (v.includes('nintendo') || v.includes('sony'))     icon = '🎮';
        else if (v.includes('amazon') || v.includes('google'))     icon = '📦';
        else if (v.includes('cisco') || v.includes('ubiquiti'))    icon = '📡';

        const classes = [
            'device-card',
            dev.is_gateway ? 'is-gateway' : '',
            dev.is_local   ? 'is-local'   : '',
        ].filter(Boolean).join(' ');

        const badges = [
            dev.is_gateway ? '<span class="device-badge badge-gateway">Gateway</span>' : '',
            dev.is_local   ? '<span class="device-badge badge-local">This PC</span>'   : '',
        ].filter(Boolean).join('');

        return `
        <div class="${classes}">
            <div class="device-icon">${icon}</div>
            <div class="device-body">
                <div class="device-hostname" title="${esc(dev.hostname || dev.ip)}">
                    ${dev.hostname ? esc(dev.hostname) : '<span class="device-no-hostname">—</span>'}
                </div>
                <div class="device-ip">${esc(dev.ip)}</div>
                <div class="device-meta">
                    <span class="device-mac">${esc(dev.mac)}</span>
                    ${dev.vendor ? `<span class="device-vendor">${esc(dev.vendor)}</span>` : ''}
                </div>
                ${badges ? `<div class="device-badges">${badges}</div>` : ''}
            </div>
        </div>`;
    }).join('');

    return statsHtml + `<div class="device-grid">${cardsHtml}</div>`;
}
