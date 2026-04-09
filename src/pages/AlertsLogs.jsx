import { useState, useMemo } from 'react';
import { motion } from 'framer-motion';
import { Bell, Filter, Search, CheckCircle, XCircle, AlertTriangle } from 'lucide-react';
import {
  PieChart, Pie, Cell, ResponsiveContainer, Tooltip,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
} from 'recharts';
import { generateAlerts, generateAlertStats } from '../data/mockData';
import './AlertsLogs.css';

const container = {
  hidden: { opacity: 0 },
  show: { opacity: 1, transition: { staggerChildren: 0.08 } },
};

const item = {
  hidden: { opacity: 0, y: 20 },
  show: { opacity: 1, y: 0, transition: { duration: 0.4 } },
};

export default function AlertsLogs() {
  const [alerts] = useState(generateAlerts(30));
  const [alertStats] = useState(generateAlertStats());
  const [severityFilter, setSeverityFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedId, setExpandedId] = useState(null);

  const filteredAlerts = useMemo(() => {
    return alerts.filter(a => {
      const matchesSeverity = severityFilter === 'all' || a.severity === severityFilter;
      const matchesSearch = searchQuery === '' ||
        a.sourceIP.includes(searchQuery) ||
        a.type.toLowerCase().includes(searchQuery.toLowerCase()) ||
        a.id.toLowerCase().includes(searchQuery.toLowerCase());
      return matchesSeverity && matchesSearch;
    });
  }, [alerts, severityFilter, searchQuery]);

  const criticalCount = alerts.filter(a => a.severity === 'critical').length;
  const warningCount = alerts.filter(a => a.severity === 'warning').length;
  const infoCount = alerts.filter(a => a.severity === 'info').length;
  const resolvedCount = alerts.filter(a => a.resolved).length;

  // Alert type distribution for bar chart
  const typeDistribution = useMemo(() => {
    const types = {};
    alerts.forEach(a => {
      types[a.type] = (types[a.type] || 0) + 1;
    });
    return Object.entries(types).map(([name, value]) => ({ name, value }));
  }, [alerts]);

  return (
    <motion.div variants={container} initial="hidden" animate="show" className="alerts-page">
      <motion.div variants={item}>
        <h1 className="page-title">Alerts & Logs</h1>
        <p className="page-subtitle">Complete alert history and anomaly logs</p>
      </motion.div>

      {/* Stats */}
      <motion.div variants={item} className="grid-4" style={{ marginTop: 24 }}>
        <div className="glass-card stat-card">
          <div className="stat-icon red">
            <AlertTriangle size={22} />
          </div>
          <div className="stat-info">
            <div className="stat-label">Critical</div>
            <div className="stat-value">{criticalCount}</div>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon amber">
            <Bell size={22} />
          </div>
          <div className="stat-info">
            <div className="stat-label">Warnings</div>
            <div className="stat-value">{warningCount}</div>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon blue">
            <Bell size={22} />
          </div>
          <div className="stat-info">
            <div className="stat-label">Info</div>
            <div className="stat-value">{infoCount}</div>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon green">
            <CheckCircle size={22} />
          </div>
          <div className="stat-info">
            <div className="stat-label">Resolved</div>
            <div className="stat-value">{resolvedCount}</div>
          </div>
        </div>
      </motion.div>

      {/* Charts Row */}
      <motion.div variants={item} className="grid-2" style={{ marginTop: 20 }}>
        {/* Alert Type Distribution */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">Attack Type Distribution</span>
          </div>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={typeDistribution} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(100,120,160,0.1)" />
              <XAxis type="number" tick={{ fill: '#8892a4', fontSize: 11 }} tickLine={false} axisLine={false} />
              <YAxis type="category" dataKey="name" tick={{ fill: '#8892a4', fontSize: 11 }} tickLine={false} axisLine={false} width={110} />
              <Tooltip
                contentStyle={{
                  background: 'rgba(12, 18, 34, 0.95)',
                  border: '1px solid rgba(100,120,160,0.2)',
                  borderRadius: 8,
                  color: '#e2e8f0',
                  fontSize: 12,
                }}
              />
              <Bar dataKey="value" fill="#00d4ff" radius={[0, 4, 4, 0]} barSize={18} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Severity Distribution Pie */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">Severity Distribution</span>
          </div>
          <ResponsiveContainer width="100%" height={180}>
            <PieChart>
              <Pie
                data={alertStats}
                cx="50%"
                cy="50%"
                innerRadius={50}
                outerRadius={75}
                paddingAngle={3}
                dataKey="value"
                stroke="none"
              >
                {alertStats.map((entry, idx) => (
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
          <div className="severity-legend">
            {alertStats.map((s, i) => (
              <div key={i} className="severity-legend-item">
                <span className="legend-dot" style={{ background: s.color }}></span>
                <span>{s.name}</span>
                <span className="mono" style={{ marginLeft: 'auto' }}>{s.value}</span>
              </div>
            ))}
          </div>
        </div>
      </motion.div>

      {/* Filters + Alert Table */}
      <motion.div variants={item} className="glass-card" style={{ marginTop: 20, overflow: 'hidden' }}>
        <div className="alerts-toolbar">
          <div className="alerts-search">
            <Search size={16} className="alerts-search-icon" />
            <input
              type="text"
              placeholder="Search by IP, type, or ID..."
              value={searchQuery}
              onChange={e => setSearchQuery(e.target.value)}
              className="alerts-search-input"
            />
          </div>
          <div className="alerts-filters">
            <Filter size={14} />
            {['all', 'critical', 'warning', 'info'].map(f => (
              <button
                key={f}
                className={`filter-btn ${severityFilter === f ? 'active' : ''}`}
                onClick={() => setSeverityFilter(f)}
              >
                {f === 'all' ? 'All' : f.charAt(0).toUpperCase() + f.slice(1)}
              </button>
            ))}
          </div>
        </div>

        <div className="alerts-table-wrapper">
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Timestamp</th>
                <th>Severity</th>
                <th>Type</th>
                <th>Source IP</th>
                <th>Target IP</th>
                <th>Protocol</th>
                <th>Packets</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {filteredAlerts.map((alert) => (
                <tr
                  key={alert.id}
                  className={`alert-table-row ${expandedId === alert.id ? 'expanded' : ''}`}
                  onClick={() => setExpandedId(expandedId === alert.id ? null : alert.id)}
                >
                  <td style={{ color: 'var(--accent-blue)' }}>{alert.id}</td>
                  <td>{alert.timestamp}</td>
                  <td><span className={`badge ${alert.severity}`}>{alert.severity}</span></td>
                  <td style={{ fontFamily: 'Inter', fontWeight: 500 }}>{alert.type}</td>
                  <td>{alert.sourceIP}</td>
                  <td>{alert.targetIP}</td>
                  <td><span className="protocol-tag">{alert.protocol}</span></td>
                  <td>{alert.packetCount.toLocaleString()}</td>
                  <td>
                    {alert.resolved ? (
                      <span className="badge success"><CheckCircle size={10} /> Resolved</span>
                    ) : (
                      <span className="badge warning"><XCircle size={10} /> Active</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="alerts-table-footer">
          Showing {filteredAlerts.length} of {alerts.length} alerts
        </div>
      </motion.div>
    </motion.div>
  );
}
