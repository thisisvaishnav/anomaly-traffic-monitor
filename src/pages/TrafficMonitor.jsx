import { useState, useEffect, useRef, useCallback } from 'react';
import { motion } from 'framer-motion';
import { Radio, Filter, Pause, Play, Download } from 'lucide-react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, PieChart, Pie, Cell,
} from 'recharts';
import { generatePacketRow, generateTrafficTimeSeries, generateProtocolDistribution } from '../data/mockData';
import { fetchApi } from '../config/api';
import './TrafficMonitor.css';

const PROTOCOL_COLORS = {
  TCP: '#00d4ff',
  UDP: '#00ff88',
  HTTP: '#a855f7',
  HTTPS: '#ffaa00',
  DNS: '#ff4466',
  ICMP: '#8892a4',
  SSH: '#6366f1',
  FTP: '#ec4899',
};

const buildProtocolDistributionFromPackets = (rows) => {
  const counts = {};
  for (const p of rows) {
    const name = p.protocol || 'Other';
    counts[name] = (counts[name] || 0) + 1;
  }
  return Object.entries(counts).map(([name, value]) => ({
    name,
    value,
    color: PROTOCOL_COLORS[name] || '#8892a4',
  }));
};

const mapTrafficPacket = (p) => ({
  id: p.id,
  timestamp:
    String(p.timestamp ?? '')
      .split(' ')
      .slice(1)
      .join(' ')
      .slice(0, 12) || String(p.timestamp ?? ''),
  srcIP: p.src_ip,
  dstIP: p.dst_ip,
  protocol: p.protocol,
  size: p.packet_size,
  status: p.status === 'anomaly' ? 'anomaly' : 'normal',
});

const container = {
  hidden: { opacity: 0 },
  show: { opacity: 1, transition: { staggerChildren: 0.08 } },
};

const item = {
  hidden: { opacity: 0, y: 20 },
  show: { opacity: 1, y: 0, transition: { duration: 0.4 } },
};

export default function TrafficMonitor() {
  const [packets, setPackets] = useState(() => Array.from({ length: 25 }, generatePacketRow));
  const [trafficData, setTrafficData] = useState(generateTrafficTimeSeries());
  const [protocolData, setProtocolData] = useState(generateProtocolDistribution());
  const [isCapturing, setIsCapturing] = useState(true);
  const [filter, setFilter] = useState('all');
  const tableRef = useRef(null);
  const chartPointsRef = useRef([]);
  const lastFetchRef = useRef(null);

  const pollTraffic = useCallback(async () => {
    if (!isCapturing) return;
    try {
      const data = await fetchApi('/api/traffic?limit=80');
      const mapped = (data.packets ?? []).map(mapTrafficPacket);
      setPackets((prev) => (mapped.length > 0 ? mapped : prev));

      setProtocolData(
        mapped.length > 0 ? buildProtocolDistributionFromPackets(mapped) : generateProtocolDistribution(),
      );

      const now = Date.now();
      const prev = lastFetchRef.current;
      let rate = mapped.length;
      if (prev && now > prev.t) {
        const dt = (now - prev.t) / 1000;
        rate = Math.max(0, (mapped.length - prev.n) / dt) + mapped.length * 0.01;
      }
      lastFetchRef.current = { t: now, n: mapped.length };

      const timeStr = new Date().toLocaleTimeString('en-US', {
        hour12: false,
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
      chartPointsRef.current = [
        ...chartPointsRef.current.slice(-59),
        { time: timeStr, packets: Math.max(1, Math.round(rate)) },
      ];
      setTrafficData(
        chartPointsRef.current.length >= 1 ? [...chartPointsRef.current] : generateTrafficTimeSeries(),
      );
    } catch {
      lastFetchRef.current = null;
      chartPointsRef.current = [];
      setPackets((prev) => {
        const newPacket = generatePacketRow();
        return [newPacket, ...prev.slice(0, 49)];
      });
      setTrafficData(generateTrafficTimeSeries());
      setProtocolData(generateProtocolDistribution());
    }
  }, [isCapturing]);

  useEffect(() => {
    if (!isCapturing) return undefined;
    pollTraffic();
    const t = setInterval(pollTraffic, 2500);
    return () => clearInterval(t);
  }, [isCapturing, pollTraffic]);

  const filteredPackets = filter === 'all'
    ? packets
    : filter === 'anomaly'
      ? packets.filter(p => p.status === 'anomaly')
      : packets.filter(p => p.protocol === filter);

  const anomalyCount = packets.filter(p => p.status === 'anomaly').length;

  return (
    <motion.div variants={container} initial="hidden" animate="show" className="traffic-page">
      <motion.div variants={item} className="page-header-row">
        <div>
          <h1 className="page-title">Traffic Monitor</h1>
          <p className="page-subtitle">Live packet capture & traffic analysis</p>
        </div>
        <div className="header-actions">
          <button
            className={`btn ${isCapturing ? 'btn-capture-active' : 'btn-secondary'}`}
            onClick={() => setIsCapturing(!isCapturing)}
          >
            {isCapturing ? <Pause size={16} /> : <Play size={16} />}
            {isCapturing ? 'Capturing' : 'Paused'}
          </button>
          <button className="btn btn-secondary">
            <Download size={16} /> Export CSV
          </button>
        </div>
      </motion.div>

      {/* Live Stats */}
      <motion.div variants={item} className="traffic-live-stats">
        <div className="live-stat">
          <Radio size={16} className="live-stat-icon" />
          <span className="live-stat-label">Total Packets</span>
          <span className="live-stat-value mono">{packets.length}</span>
        </div>
        <div className="live-stat">
          <span className="status-dot active"></span>
          <span className="live-stat-label">Normal</span>
          <span className="live-stat-value mono" style={{ color: 'var(--accent-green)' }}>{packets.length - anomalyCount}</span>
        </div>
        <div className="live-stat">
          <span className="status-dot error"></span>
          <span className="live-stat-label">Anomalous</span>
          <span className="live-stat-value mono" style={{ color: 'var(--accent-red)' }}>{anomalyCount}</span>
        </div>
      </motion.div>

      {/* Traffic Chart */}
      <motion.div variants={item} className="glass-card chart-container" style={{ marginTop: 20 }}>
        <div className="chart-header">
          <span className="chart-title">Traffic Volume (Packets/s)</span>
          <div className="chart-legend">
            <span className="legend-item"><span className="legend-dot" style={{ background: '#00d4ff' }}></span>Current</span>
            <span className="legend-item"><span className="legend-dot" style={{ background: 'rgba(255,68,102,0.5)' }}></span>Anomaly Zone</span>
          </div>
        </div>
        <ResponsiveContainer width="100%" height={220}>
          <AreaChart data={trafficData}>
            <defs>
              <linearGradient id="trafficGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#00d4ff" stopOpacity={0.3} />
                <stop offset="95%" stopColor="#00d4ff" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="rgba(100,120,160,0.1)" />
            <XAxis dataKey="time" tick={{ fill: '#8892a4', fontSize: 11 }} tickLine={false} axisLine={false} interval={9} />
            <YAxis tick={{ fill: '#8892a4', fontSize: 11 }} tickLine={false} axisLine={false} width={50} />
            <Tooltip
              contentStyle={{
                background: 'rgba(12, 18, 34, 0.95)',
                border: '1px solid rgba(100,120,160,0.2)',
                borderRadius: 8,
                color: '#e2e8f0',
                fontSize: 12,
              }}
            />
            <Area type="monotone" dataKey="packets" stroke="#00d4ff" strokeWidth={2} fill="url(#trafficGrad)" dot={false} />
          </AreaChart>
        </ResponsiveContainer>
      </motion.div>

      {/* Bottom Section */}
      <motion.div variants={item} className="grid-2-1" style={{ marginTop: 20 }}>
        {/* Packet Table */}
        <div className="glass-card" style={{ overflow: 'hidden' }}>
          <div className="table-header">
            <span className="chart-title" style={{ padding: '16px 20px 0' }}>Live Packet Capture</span>
            <div className="filter-row">
              <Filter size={14} />
              <select className="filter-select" value={filter} onChange={e => setFilter(e.target.value)}>
                <option value="all">All Packets</option>
                <option value="anomaly">Anomalies Only</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="HTTP">HTTP</option>
                <option value="DNS">DNS</option>
              </select>
            </div>
          </div>
          <div className="packet-table-wrapper" ref={tableRef}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Source IP</th>
                  <th>Dest IP</th>
                  <th>Protocol</th>
                  <th>Size</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {filteredPackets.map((p) => (
                  <tr key={p.id} className={p.status === 'anomaly' ? 'row-anomaly' : ''}>
                    <td>{p.timestamp}</td>
                    <td>{p.srcIP}</td>
                    <td>{p.dstIP}</td>
                    <td><span className="protocol-tag">{p.protocol}</span></td>
                    <td>{p.size} B</td>
                    <td><span className={`badge ${p.status === 'anomaly' ? 'critical' : 'success'}`}>{p.status}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Protocol Pie */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">Protocols</span>
          </div>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie
                data={protocolData}
                cx="50%"
                cy="50%"
                innerRadius={50}
                outerRadius={78}
                paddingAngle={3}
                dataKey="value"
                stroke="none"
              >
                {protocolData.map((entry, idx) => (
                  <Cell key={idx} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  background: 'rgba(12, 18, 34, 0.95)',
                  border: '1px solid rgba(100,120,160,0.2)',
                  borderRadius: 8,
                  color: '#e2e8f0',
                  fontSize: 12,
                }}
              />
            </PieChart>
          </ResponsiveContainer>
          <div className="protocol-legend" style={{ marginTop: 8 }}>
            {protocolData.map((p, i) => (
              <div key={i} className="protocol-item">
                <span className="legend-dot" style={{ background: p.color }}></span>
                <span className="protocol-name">{p.name}</span>
                <span className="protocol-value mono">{p.value}</span>
              </div>
            ))}
          </div>
        </div>
      </motion.div>
    </motion.div>
  );
}
