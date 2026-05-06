import { useState, useEffect, useRef, useCallback } from 'react';
import { motion } from 'framer-motion';
import {
  Activity,
  Wifi,
  ShieldAlert,
  AlertTriangle,
  Cpu,
  HardDrive,
  MemoryStick,
  Clock,
  TrendingUp,
  TrendingDown,
  ArrowRight,
} from 'lucide-react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, PieChart, Pie, Cell,
} from 'recharts';
import { generateTrafficTimeSeries, generateProtocolDistribution, generateSystemHealth, generateAlerts } from '../data/mockData';
import { fetchApi } from '../config/api';
import './Dashboard.css';

const container = {
  hidden: { opacity: 0 },
  show: {
    opacity: 1,
    transition: { staggerChildren: 0.08 },
  },
};

const item = {
  hidden: { opacity: 0, y: 20 },
  show: { opacity: 1, y: 0, transition: { duration: 0.4 } },
};

export default function Dashboard() {
  const [usingApi, setUsingApi] = useState(false);
  const [trafficData, setTrafficData] = useState(generateTrafficTimeSeries());
  const [protocolData, setProtocolData] = useState(generateProtocolDistribution());
  const [health, setHealth] = useState(generateSystemHealth());
  const [alerts, setAlerts] = useState(generateAlerts(5));
  const lastTotalRef = useRef(null);
  const chartPointsRef = useRef([]);

  const loadFromApi = useCallback(async () => {
    try {
      const [dash, status] = await Promise.all([
        fetchApi('/api/dashboard'),
        fetchApi('/api/status'),
      ]);

      setUsingApi(true);
      const total = dash.stats?.total_packets ?? 0;
      const now = Date.now();
      const prev = lastTotalRef.current;
      let pps = 0;
      if (prev && now > prev.t) {
        const dt = (now - prev.t) / 1000;
        pps = Math.max(0, Math.round((total - prev.packets) / dt));
      }
      lastTotalRef.current = { t: now, packets: total };

      const timeStr = new Date().toLocaleTimeString('en-US', {
        hour12: false,
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
      const baseline = Math.max(0, Math.round(pps * 0.88));
      chartPointsRef.current = [
        ...chartPointsRef.current.slice(-59),
        { time: timeStr, packets: pps || baseline || 120, baseline },
      ];
      setTrafficData([...chartPointsRef.current]);

      setProtocolData(
        Array.isArray(dash.protocol_distribution) && dash.protocol_distribution.length > 0
          ? dash.protocol_distribution
          : generateProtocolDistribution(),
      );

      setHealth((prev) => ({
        ...prev,
        packetsProcessed: total,
        activeConnections: dash.stats?.active_connections ?? prev.activeConnections,
        anomaliesDetected: dash.stats?.anomalies_detected ?? prev.anomaliesDetected,
        alertsToday: dash.stats?.alerts_today ?? prev.alertsToday,
        uptime: status?.uptime ?? prev.uptime,
        detectionAccuracy: ((dash.detection_accuracy ?? 0) * 100).toFixed(1),
        falsePositiveRate: ((dash.false_positive_rate ?? 0) * 100).toFixed(1),
      }));

      const rawAlerts = dash.recent_alerts;
      if (Array.isArray(rawAlerts) && rawAlerts.length > 0) {
        setAlerts(
          rawAlerts.map((a) => ({
            id: a.id,
            severity: a.severity,
            type: a.alert_type,
            sourceIP: a.source_ip,
            targetIP: a.target_ip,
            timestamp: a.timestamp,
          })),
        );
      }
    } catch {
      setUsingApi(false);
      lastTotalRef.current = null;
      chartPointsRef.current = [];
      setTrafficData(generateTrafficTimeSeries());
      setProtocolData(generateProtocolDistribution());
      setHealth(generateSystemHealth());
      setAlerts(generateAlerts(5));
    }
  }, []);

  useEffect(() => {
    loadFromApi();
    const id = setInterval(loadFromApi, 5000);
    return () => clearInterval(id);
  }, [loadFromApi]);

  const stats = [
    {
      label: usingApi ? 'Total records' : 'Packets / sec',
      value: health.packetsProcessed.toLocaleString(),
      icon: Activity,
      color: 'blue',
      change: '+12.4%',
      up: true,
    },
    {
      label: 'Active Connections',
      value: health.activeConnections,
      icon: Wifi,
      color: 'green',
      change: '+3.2%',
      up: true,
    },
    {
      label: 'Anomalies Detected',
      value: health.anomaliesDetected,
      icon: ShieldAlert,
      color: 'amber',
      change: '-5.1%',
      up: false,
    },
    {
      label: 'Alerts Today',
      value: health.alertsToday,
      icon: AlertTriangle,
      color: 'red',
      change: '+2.8%',
      up: true,
    },
  ];

  return (
    <motion.div variants={container} initial="hidden" animate="show" className="dashboard-page">
      <motion.div variants={item}>
        <h1 className="page-title">Dashboard</h1>
        <p className="page-subtitle">Real-time network traffic monitoring & anomaly detection overview</p>
      </motion.div>

      {/* Stats Grid */}
      <motion.div variants={item} className="grid-4" style={{ marginTop: 24 }}>
        {stats.map((s, i) => (
          <div key={i} className="glass-card stat-card glass-card-glow">
            <div className={`stat-icon ${s.color}`}>
              <s.icon size={22} />
            </div>
            <div className="stat-info">
              <div className="stat-label">{s.label}</div>
              <div className="stat-value">{s.value}</div>
              <div className={`stat-change ${s.up ? 'up' : 'down'}`}>
                {s.up ? <TrendingUp size={12} /> : <TrendingDown size={12} />}
                {s.change}
              </div>
            </div>
          </div>
        ))}
      </motion.div>

      {/* Charts Row */}
      <motion.div variants={item} className="grid-2-1" style={{ marginTop: 20 }}>
        {/* Traffic Chart */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">Live Traffic Volume</span>
            <div className="chart-legend">
              <span className="legend-item"><span className="legend-dot" style={{ background: '#00d4ff' }}></span>Packets</span>
              <span className="legend-item"><span className="legend-dot" style={{ background: '#a855f7' }}></span>Baseline</span>
            </div>
          </div>
          <ResponsiveContainer width="100%" height={280}>
            <AreaChart data={trafficData}>
              <defs>
                <linearGradient id="packetGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#00d4ff" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#00d4ff" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="baselineGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#a855f7" stopOpacity={0.15} />
                  <stop offset="95%" stopColor="#a855f7" stopOpacity={0} />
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
              <Area type="monotone" dataKey="baseline" stroke="#a855f7" strokeWidth={1.5} fill="url(#baselineGrad)" dot={false} />
              <Area type="monotone" dataKey="packets" stroke="#00d4ff" strokeWidth={2} fill="url(#packetGrad)" dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Protocol Distribution */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">Protocol Distribution</span>
          </div>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie
                data={protocolData}
                cx="50%"
                cy="50%"
                innerRadius={55}
                outerRadius={80}
                paddingAngle={3}
                dataKey="value"
                stroke="none"
              >
                {protocolData.map((entry, index) => (
                  <Cell key={index} fill={entry.color} />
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
          <div className="protocol-legend">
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

      {/* Bottom Row */}
      <motion.div variants={item} className="grid-2" style={{ marginTop: 20 }}>
        {/* System Health */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">System Health</span>
            <div className="system-uptime">
              <Clock size={14} />
              <span className="mono">{health.uptime}</span>
            </div>
          </div>
          <div className="health-metrics">
            <div className="health-metric">
              <div className="health-meta">
                <Cpu size={16} className="health-icon" />
                <span>CPU Usage</span>
                <span className="mono health-pct">{health.cpu.toFixed(1)}%</span>
              </div>
              <div className="progress-bar">
                <div className="progress-fill blue" style={{ width: `${health.cpu}%` }}></div>
              </div>
            </div>
            <div className="health-metric">
              <div className="health-meta">
                <MemoryStick size={16} className="health-icon" />
                <span>Memory</span>
                <span className="mono health-pct">{health.memory.toFixed(1)}%</span>
              </div>
              <div className="progress-bar">
                <div className="progress-fill green" style={{ width: `${health.memory}%` }}></div>
              </div>
            </div>
            <div className="health-metric">
              <div className="health-meta">
                <HardDrive size={16} className="health-icon" />
                <span>Disk</span>
                <span className="mono health-pct">{health.disk.toFixed(1)}%</span>
              </div>
              <div className="progress-bar">
                <div className="progress-fill amber" style={{ width: `${health.disk}%` }}></div>
              </div>
            </div>
          </div>
          <div className="health-stats-row">
            <div className="health-stat">
              <span className="health-stat-label">Detection Accuracy</span>
              <span className="health-stat-value mono" style={{ color: 'var(--accent-green)' }}>{health.detectionAccuracy}%</span>
            </div>
            <div className="health-stat">
              <span className="health-stat-label">False Positive Rate</span>
              <span className="health-stat-value mono" style={{ color: 'var(--accent-amber)' }}>{health.falsePositiveRate}%</span>
            </div>
          </div>
        </div>

        {/* Recent Alerts */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">Recent Alerts</span>
            <a href="/alerts" className="view-all-link">
              View All <ArrowRight size={14} />
            </a>
          </div>
          <div className="recent-alerts-list">
            {alerts.map((alert, i) => {
              const displayTime = alert.timestamp?.includes(', ')
                ? alert.timestamp.split(', ')[1]
                : (alert.timestamp || '').split(/\s+/).slice(1).join(' ') || alert.timestamp;
              return (
              <div key={alert.id || i} className="alert-row">
                <span className={`badge ${alert.severity}`}>{alert.severity}</span>
                <div className="alert-row-info">
                  <span className="alert-row-type">{alert.type}</span>
                  <span className="alert-row-ip mono">{alert.sourceIP}</span>
                </div>
                <span className="alert-row-time mono">{displayTime}</span>
              </div>
            );})}
          </div>
        </div>
      </motion.div>
    </motion.div>
  );
}
