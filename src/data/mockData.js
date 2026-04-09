// Simulated data generators for the Network Traffic Monitoring Dashboard

// Generate a random IP address
export function randomIP() {
  const subnets = ['192.168.1', '10.0.0', '172.16.0', '203.0.113', '198.51.100'];
  return `${subnets[Math.floor(Math.random() * subnets.length)]}.${Math.floor(Math.random() * 255)}`;
}

// Random attacker IPs
export function randomAttackerIP() {
  const attackers = ['45.33.32.156', '185.220.101.33', '91.240.118.172', '23.129.64.210', '104.244.78.55'];
  return attackers[Math.floor(Math.random() * attackers.length)];
}

// Protocols
const PROTOCOLS = ['TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS', 'ICMP', 'SSH', 'FTP'];
const ATTACK_TYPES = ['DoS', 'DDoS', 'Port Scan', 'Brute Force', 'SYN Flood', 'DNS Amplification'];

export function randomProtocol() {
  return PROTOCOLS[Math.floor(Math.random() * PROTOCOLS.length)];
}

// Generate traffic data point
export function generateTrafficPoint(time) {
  const basePackets = 1200 + Math.sin(time * 0.1) * 300;
  const noise = (Math.random() - 0.5) * 200;
  const isAnomaly = Math.random() < 0.08;
  const anomalySpike = isAnomaly ? Math.random() * 2000 + 1000 : 0;
  
  return {
    time: formatTime(time),
    packets: Math.round(basePackets + noise + anomalySpike),
    bandwidth: Math.round((basePackets + noise + anomalySpike) * 0.8),
    baseline: Math.round(basePackets),
    anomaly: isAnomaly,
    timestamp: time,
  };
}

// Generate time-series traffic data
export function generateTrafficTimeSeries(points = 60) {
  const data = [];
  const now = Date.now();
  for (let i = points; i > 0; i--) {
    const time = now - i * 5000;
    data.push(generateTrafficPoint(i));
  }
  return data;
}

// Format time for display
function formatTime(index) {
  const d = new Date();
  d.setSeconds(d.getSeconds() - (60 - index) * 5);
  return d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

// Generate protocol distribution data
export function generateProtocolDistribution() {
  return [
    { name: 'TCP', value: 3842, color: '#00d4ff' },
    { name: 'UDP', value: 1921, color: '#00ff88' },
    { name: 'HTTP', value: 2156, color: '#a855f7' },
    { name: 'HTTPS', value: 3205, color: '#ffaa00' },
    { name: 'DNS', value: 987, color: '#ff4466' },
    { name: 'ICMP', value: 342, color: '#8892a4' },
  ];
}

// Generate a single packet row
export function generatePacketRow() {
  const isAnomaly = Math.random() < 0.12;
  const protocol = randomProtocol();
  return {
    id: Math.random().toString(36).substr(2, 9),
    timestamp: new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3 }),
    srcIP: isAnomaly ? randomAttackerIP() : randomIP(),
    dstIP: randomIP(),
    protocol,
    size: Math.floor(Math.random() * 1400) + 64,
    status: isAnomaly ? 'anomaly' : 'normal',
    flags: isAnomaly ? 'SYN' : ['ACK', 'PSH', 'FIN', 'SYN-ACK'][Math.floor(Math.random() * 4)],
  };
}

// Generate anomaly data
export function generateAnomalyData() {
  const types = {};
  ATTACK_TYPES.forEach(t => { types[t] = Math.floor(Math.random() * 30) + 5; });
  return types;
}

// Generate anomaly timeline
export function generateAnomalyTimeline(points = 24) {
  const data = [];
  for (let i = 0; i < points; i++) {
    const hour = `${String(i).padStart(2, '0')}:00`;
    data.push({
      time: hour,
      anomalies: Math.floor(Math.random() * 15) + (i > 8 && i < 20 ? 5 : 0),
      threshold: 10,
    });
  }
  return data;
}

// Generate cluster data (K-Means simulation)
export function generateClusterData(count = 150) {
  const clusters = [
    { cx: 30, cy: 60, label: 'Normal HTTP' },
    { cx: 70, cy: 30, label: 'Normal DNS' },
    { cx: 50, cy: 80, label: 'Normal TCP' },
    { cx: 85, cy: 75, label: 'Anomalous' },
  ];
  
  const points = [];
  for (let i = 0; i < count; i++) {
    const cluster = i < count * 0.8
      ? clusters[Math.floor(Math.random() * 3)]
      : clusters[3];
    points.push({
      x: cluster.cx + (Math.random() - 0.5) * 20,
      y: cluster.cy + (Math.random() - 0.5) * 20,
      cluster: cluster.label,
      isAnomaly: cluster.label === 'Anomalous',
    });
  }
  return points;
}

// Generate baseline comparison data
export function generateBaselineData() {
  const features = ['Packet Rate', 'Byte Size', 'Flow Duration', 'Conn. Count', 'SYN Ratio'];
  return features.map(f => ({
    feature: f,
    baseline: Math.random() * 100 + 50,
    current: Math.random() * 100 + 50 + (Math.random() < 0.3 ? 80 : 0),
    stdDev: Math.random() * 15 + 5,
  }));
}

// Generate alerts
export function generateAlerts(count = 20) {
  const alerts = [];
  const severities = ['critical', 'warning', 'info'];
  for (let i = 0; i < count; i++) {
    const severity = severities[Math.floor(Math.random() * severities.length)];
    const attackType = ATTACK_TYPES[Math.floor(Math.random() * ATTACK_TYPES.length)];
    const d = new Date();
    d.setMinutes(d.getMinutes() - Math.floor(Math.random() * 120));
    alerts.push({
      id: `ALT-${String(1000 + i).padStart(4, '0')}`,
      timestamp: d.toLocaleString('en-US', { hour12: false }),
      severity,
      type: attackType,
      sourceIP: randomAttackerIP(),
      targetIP: randomIP(),
      description: `${attackType} detected from ${randomAttackerIP()}`,
      protocol: randomProtocol(),
      packetCount: Math.floor(Math.random() * 5000) + 100,
      resolved: Math.random() < 0.3,
    });
  }
  return alerts.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
}

// System health metrics
export function generateSystemHealth() {
  return {
    cpu: Math.random() * 40 + 30,
    memory: Math.random() * 30 + 45,
    disk: Math.random() * 20 + 35,
    uptime: '14d 7h 23m',
    packetsProcessed: Math.floor(Math.random() * 1000000) + 5000000,
    activeConnections: Math.floor(Math.random() * 500) + 200,
    anomaliesDetected: Math.floor(Math.random() * 50) + 12,
    alertsToday: Math.floor(Math.random() * 20) + 5,
    detectionAccuracy: (95 + Math.random() * 4).toFixed(1),
    falsePositiveRate: (1.5 + Math.random() * 2).toFixed(1),
  };
}

// Alert severity stats
export function generateAlertStats() {
  return [
    { name: 'Critical', value: Math.floor(Math.random() * 10) + 3, color: '#ff4466' },
    { name: 'Warning', value: Math.floor(Math.random() * 20) + 10, color: '#ffaa00' },
    { name: 'Info', value: Math.floor(Math.random() * 30) + 15, color: '#00d4ff' },
  ];
}
