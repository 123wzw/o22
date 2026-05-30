const API_BASE = 'http://localhost:3000';
let socket;
let latencyChart, throughputChart;
let allSensors = [];
let currentPage = 1;
const pageSize = 10;
let alerts = [];
const maxAlerts = 50;

document.addEventListener('DOMContentLoaded', () => {
    initializeCharts();
    connectWebSocket();
    updateTime();
    setInterval(updateTime, 1000);
    
    document.getElementById('sensorSearch').addEventListener('input', filterSensors);
    document.getElementById('sensorTypeFilter').addEventListener('change', filterSensors);
    
    loadInitialData();
});

function updateTime() {
    const now = new Date();
    document.getElementById('currentTime').textContent = now.toLocaleString('zh-CN');
}

function initializeCharts() {
    const chartOptions = {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 300 },
        plugins: {
            legend: { display: false }
        },
        scales: {
            x: {
                grid: { color: 'rgba(148, 163, 184, 0.1)' },
                ticks: { color: '#94a3b8', maxTicksLimit: 6 }
            },
            y: {
                grid: { color: 'rgba(148, 163, 184, 0.1)' },
                ticks: { color: '#94a3b8' }
            }
        }
    };

    const latencyCtx = document.getElementById('latencyChart').getContext('2d');
    latencyChart = new Chart(latencyCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: '延迟 (ms)',
                data: [],
                borderColor: '#06b6d4',
                backgroundColor: 'rgba(6, 182, 212, 0.1)',
                fill: true,
                tension: 0.4,
                pointRadius: 0,
                borderWidth: 2
            }, {
                label: '目标线',
                data: [],
                borderColor: '#22c55e',
                borderDash: [5, 5],
                pointRadius: 0,
                borderWidth: 1
            }]
        },
        options: {
            ...chartOptions,
            scales: {
                ...chartOptions.scales,
                y: {
                    ...chartOptions.scales.y,
                    min: 0,
                    max: 2
                }
            }
        }
    });

    const throughputCtx = document.getElementById('throughputChart').getContext('2d');
    throughputChart = new Chart(throughputCtx, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [{
                label: 'Packets/s',
                data: [],
                backgroundColor: 'rgba(34, 197, 94, 0.6)',
                borderColor: '#22c55e',
                borderWidth: 1,
                borderRadius: 4
            }]
        },
        options: chartOptions
    });
}

function connectWebSocket() {
    try {
        socket = io(API_BASE, { transports: ['websocket'] });

        socket.on('connect', () => {
            updateConnectionStatus(true);
            socket.emit('subscribe:metrics');
            addAlert('info', 'WebSocket连接成功');
        });

        socket.on('disconnect', () => {
            updateConnectionStatus(false);
            addAlert('warning', 'WebSocket连接断开');
        });

        socket.on('connect_error', () => {
            updateConnectionStatus(false);
            setTimeout(connectWebSocket, 3000);
        });

        socket.on('metrics:update', (data) => {
            updateDashboard(data);
        });

    } catch (error) {
        console.error('WebSocket连接失败:', error);
        setTimeout(connectWebSocket, 3000);
    }
}

function updateConnectionStatus(connected) {
    const statusEl = document.getElementById('connectionStatus');
    if (connected) {
        statusEl.className = 'flex items-center space-x-2 px-3 py-1.5 rounded-full bg-green-500/20 text-green-400 pulse-green';
        statusEl.innerHTML = '<span class="w-2 h-2 rounded-full bg-green-500"></span><span class="text-sm font-medium">已连接</span>';
    } else {
        statusEl.className = 'flex items-center space-x-2 px-3 py-1.5 rounded-full bg-red-500/20 text-red-400 pulse-red';
        statusEl.innerHTML = '<span class="w-2 h-2 rounded-full bg-red-500"></span><span class="text-sm font-medium">未连接</span>';
    }
}

function updateDashboard(data) {
    document.getElementById('mecId').textContent = data.mecId;

    const urllc = data.urllcCompliance;
    document.getElementById('latencyValue').textContent = urllc.endToEndLatencyMs;
    document.getElementById('latencyP99999').textContent = urllc.p99999LatencyMs;
    document.getElementById('latencyBar').style.width = Math.min(parseFloat(urllc.endToEndLatencyMs) * 100, 100) + '%';
    
    document.getElementById('reliabilityValue').textContent = urllc.reliabilityPercent;
    document.getElementById('packetLoss').textContent = (100 - parseFloat(urllc.reliabilityPercent)).toFixed(5);
    document.getElementById('reliabilityBar').style.width = urllc.reliabilityPercent + '%';
    
    document.getElementById('sensorCount').textContent = data.connectedSensors;
    document.getElementById('sessionCount').textContent = data.activeSessions;
    document.getElementById('sensorBar').style.width = Math.min((data.connectedSensors / 1500) * 100, 100) + '%';

    const badge = document.getElementById('urllcBadge');
    if (urllc.meetsAllRequirements) {
        badge.className = 'px-4 py-2 rounded-full text-sm font-bold bg-green-500/20 text-green-400 border border-green-500/30';
        badge.textContent = '✓ URLLC 合规';
    } else {
        badge.className = 'px-4 py-2 rounded-full text-sm font-bold bg-red-500/20 text-red-400 border border-red-500/30';
        badge.textContent = '✗ 不合规';
    }

    updateProtocolStats(data);
    updateCharts(data);

    if (parseFloat(urllc.endToEndLatencyMs) >= 1.0) {
        addAlert('error', `延迟超过目标: ${urllc.endToEndLatencyMs}ms`);
    }
    if (parseFloat(urllc.reliabilityPercent) < 99.999) {
        addAlert('error', `可靠性低于目标: ${urllc.reliabilityPercent}%`);
    }
}

function updateProtocolStats(data) {
    const pfcp = data.pfcp;
    document.getElementById('pfcpSessions').textContent = pfcp.activeSessions;
    document.getElementById('pfcpPDRs').textContent = pfcp.pdrCount;
    document.getElementById('pfcpFARs').textContent = pfcp.farCount;
    document.getElementById('pfcpQERs').textContent = pfcp.qerCount;
    document.getElementById('pfcpForwardRate').textContent = pfcp.packets.forwardingRate + '%';

    const srv6 = data.srv6;
    document.getElementById('srv6SIDs').textContent = srv6.sidCount;
    document.getElementById('srv6Policies').textContent = srv6.policyCount;
    document.getElementById('srv6Steering').textContent = srv6.steeringCount;
    document.getElementById('srv6Segments').textContent = srv6.packets.processedSegments;
    document.getElementById('srv6Encap').textContent = `${srv6.packets.encapsulated}/${srv6.packets.decapsulated}`;

    const tsn = data.tsn;
    document.getElementById('tsnStreams').textContent = tsn.streams.active;
    document.getElementById('tsnTalkers').textContent = tsn.streams.talkers;
    document.getElementById('tsnListeners').textContent = tsn.streams.listeners;
    document.getElementById('tsnBindings').textContent = tsn.ueBindings;
    document.getElementById('tsnTransRate').textContent = tsn.packets.translationRate + '%';
}

function updateCharts(data) {
    const now = new Date();
    const timeLabel = now.toLocaleTimeString('zh-CN', { hour12: false });

    const latency = parseFloat(data.urllcCompliance.endToEndLatencyMs);
    latencyChart.data.labels.push(timeLabel);
    latencyChart.data.datasets[0].data.push(latency);
    latencyChart.data.datasets[1].data.push(1.0);
    
    if (latencyChart.data.labels.length > 30) {
        latencyChart.data.labels.shift();
        latencyChart.data.datasets[0].data.shift();
        latencyChart.data.datasets[1].data.shift();
    }
    latencyChart.update('none');

    const pfcp = data.pfcp;
    const srv6 = data.srv6;
    const totalPackets = pfcp.packets.forwarded + srv6.packets.forwarded;
    
    throughputChart.data.labels.push(timeLabel);
    throughputChart.data.datasets[0].data.push(totalPackets);
    
    if (throughputChart.data.labels.length > 20) {
        throughputChart.data.labels.shift();
        throughputChart.data.datasets[0].data.shift();
    }
    throughputChart.update('none');
}

async function loadInitialData() {
    try {
        const response = await fetch(`${API_BASE}/api/sensors`);
        const data = await response.json();
        allSensors = data.sensors || [];
        renderSensorTable();
    } catch (error) {
        console.error('加载传感器数据失败:', error);
    }

    setInterval(async () => {
        try {
            const response = await fetch(`${API_BASE}/api/sensors`);
            const data = await response.json();
            allSensors = data.sensors || [];
            renderSensorTable();
        } catch (error) {
            console.error('刷新传感器数据失败:', error);
        }
    }, 5000);
}

function filterSensors() {
    currentPage = 1;
    renderSensorTable();
}

function renderSensorTable() {
    const searchTerm = document.getElementById('sensorSearch').value.toLowerCase();
    const typeFilter = document.getElementById('sensorTypeFilter').value;

    let filtered = allSensors.filter(sensor => {
        const matchesSearch = sensor.sensorId.toLowerCase().includes(searchTerm) ||
                             sensor.type.toLowerCase().includes(searchTerm) ||
                             sensor.location.toLowerCase().includes(searchTerm);
        const matchesType = typeFilter === 'all' || sensor.type === typeFilter;
        return matchesSearch && matchesType;
    });

    const totalPages = Math.ceil(filtered.length / pageSize);
    const startIndex = (currentPage - 1) * pageSize;
    const pageData = filtered.slice(startIndex, startIndex + pageSize);

    const tableBody = document.getElementById('sensorTable');
    tableBody.innerHTML = '';

    if (pageData.length === 0) {
        tableBody.innerHTML = `
            <tr>
                <td colspan="7" class="py-8 text-center text-slate-500">暂无传感器数据</td>
            </tr>
        `;
    } else {
        pageData.forEach(sensor => {
            const typeColors = {
                temperature: 'text-red-400 bg-red-500/20',
                pressure: 'text-blue-400 bg-blue-500/20',
                vibration: 'text-yellow-400 bg-yellow-500/20',
                humidity: 'text-cyan-400 bg-cyan-500/20',
                current: 'text-green-400 bg-green-500/20',
                voltage: 'text-purple-400 bg-purple-500/20',
                flow: 'text-teal-400 bg-teal-500/20',
                position: 'text-orange-400 bg-orange-500/20',
                force: 'text-pink-400 bg-pink-500/20',
                torque: 'text-indigo-400 bg-indigo-500/20'
            };

            const typeClass = typeColors[sensor.type] || 'text-slate-400 bg-slate-500/20';
            const statusClass = sensor.status === 'ACTIVE' 
                ? 'text-green-400 bg-green-500/20' 
                : 'text-red-400 bg-red-500/20';
            const qosClass = sensor.qosProfile === 'urllc' 
                ? 'text-cyan-400 bg-cyan-500/20' 
                : 'text-slate-400 bg-slate-500/20';

            const lastUpdate = sensor.lastDataReceived 
                ? new Date(sensor.lastDataReceived).toLocaleTimeString('zh-CN')
                : '--';

            tableBody.innerHTML += `
                <tr class="hover:bg-slate-800/50 transition-colors">
                    <td class="py-3 font-mono text-sm">${sensor.sensorId}</td>
                    <td class="py-3">
                        <span class="px-2 py-0.5 rounded text-xs ${typeClass}">${sensor.type}</span>
                    </td>
                    <td class="py-3 text-slate-400 text-sm">${sensor.location}</td>
                    <td class="py-3">
                        <span class="px-2 py-0.5 rounded text-xs ${qosClass}">${sensor.qosProfile}</span>
                    </td>
                    <td class="py-3">
                        <span class="px-2 py-0.5 rounded text-xs ${statusClass}">${sensor.status}</span>
                    </td>
                    <td class="py-3 font-mono text-sm text-slate-300">${sensor.dataCount?.toLocaleString() || 0}</td>
                    <td class="py-3 text-sm text-slate-400">${lastUpdate}</td>
                </tr>
            `;
        });
    }

    const pagination = document.getElementById('sensorPagination');
    pagination.innerHTML = `
        <span>显示 ${startIndex + 1}-${Math.min(startIndex + pageSize, filtered.length)} / ${filtered.length}</span>
        <div class="flex space-x-2">
            <button onclick="prevPage()" class="px-3 py-1 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-50 transition-colors" 
                ${currentPage === 1 ? 'disabled' : ''}>上一页</button>
            <button onclick="nextPage()" class="px-3 py-1 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-50 transition-colors"
                ${currentPage >= totalPages ? 'disabled' : ''}>下一页</button>
        </div>
    `;
}

function prevPage() {
    if (currentPage > 1) {
        currentPage--;
        renderSensorTable();
    }
}

function nextPage() {
    const searchTerm = document.getElementById('sensorSearch').value.toLowerCase();
    const typeFilter = document.getElementById('sensorTypeFilter').value;
    const filtered = allSensors.filter(sensor => {
        const matchesSearch = sensor.sensorId.toLowerCase().includes(searchTerm) ||
                             sensor.type.toLowerCase().includes(searchTerm) ||
                             sensor.location.toLowerCase().includes(searchTerm);
        const matchesType = typeFilter === 'all' || sensor.type === typeFilter;
        return matchesSearch && matchesType;
    });
    const totalPages = Math.ceil(filtered.length / pageSize);
    
    if (currentPage < totalPages) {
        currentPage++;
        renderSensorTable();
    }
}

function addAlert(type, message) {
    const now = new Date();
    const alert = {
        id: Date.now(),
        type,
        message,
        timestamp: now.toLocaleString('zh-CN')
    };

    alerts.unshift(alert);
    if (alerts.length > maxAlerts) {
        alerts.pop();
    }

    const typeClasses = {
        info: 'border-l-blue-500 bg-blue-500/10 text-blue-400',
        warning: 'border-l-yellow-500 bg-yellow-500/10 text-yellow-400',
        error: 'border-l-red-500 bg-red-500/10 text-red-400',
        success: 'border-l-green-500 bg-green-500/10 text-green-400'
    };

    const typeIcons = {
        info: 'ℹ️',
        warning: '⚠️',
        error: '🚨',
        success: '✅'
    };

    const alertLog = document.getElementById('alertLog');
    const alertHtml = alerts.slice(0, 20).map(a => `
        <div class="flex items-start space-x-3 p-3 rounded-lg border-l-4 ${typeClasses[a.type]}">
            <span class="text-lg">${typeIcons[a.type]}</span>
            <div class="flex-1">
                <p class="text-sm">${a.message}</p>
                <p class="text-xs text-slate-500 mt-1">${a.timestamp}</p>
            </div>
        </div>
    `).join('');

    alertLog.innerHTML = alertHtml || '<div class="text-sm text-slate-500 text-center py-4">暂无告警</div>';
}

function testPacketSend() {
    fetch(`${API_BASE}/api/packet/send`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            sourceIp: '10.0.1.100',
            destinationIp: '10.0.1.1',
            protocol: 17,
            sourcePort: 5000,
            destinationPort: 5000,
            payload: { test: true, value: Math.random() },
            payloadSize: 64,
            dscp: 46,
            qfi: 9
        })
    })
    .then(res => res.json())
    .then(data => {
        addAlert('success', `测试包发送成功，延迟: ${data.endToEndLatency}`);
    })
    .catch(err => {
        addAlert('error', `测试包发送失败: ${err.message}`);
    });
}
