import { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import { ShieldCheck, ShieldAlert, Target, Crosshair, BarChart3, Zap } from 'lucide-react';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, ScatterChart, Scatter, ZAxis,
  RadarChart, PolarGrid, PolarAngleAxis, PolarRadiusAxis, Radar,
  ReferenceLine,
} from 'recharts';
import { generateAnomalyTimeline, generateClusterData, generateBaselineData } from '../data/mockData';
import './AnomalyDetection.css';

const container = {
  hidden: { opacity: 0 },
  show: { opacity: 1, transition: { staggerChildren: 0.08 } },
};

const item = {
  hidden: { opacity: 0, y: 20 },
  show: { opacity: 1, y: 0, transition: { duration: 0.4 } },
};

export default function AnomalyDetection() {
  const [timelineData, setTimelineData] = useState(generateAnomalyTimeline());
  const [clusterData] = useState(generateClusterData());
  const [baselineData, setBaselineData] = useState(generateBaselineData());

  useEffect(() => {
    const interval = setInterval(() => {
      setTimelineData(generateAnomalyTimeline());
      setBaselineData(generateBaselineData());
    }, 8000);
    return () => clearInterval(interval);
  }, []);

  const totalAnomalies = timelineData.reduce((sum, d) => sum + d.anomalies, 0);
  const peakHour = timelineData.reduce((max, d) => d.anomalies > max.anomalies ? d : max, timelineData[0]);

  const normalClusters = clusterData.filter(p => !p.isAnomaly);
  const anomalyClusters = clusterData.filter(p => p.isAnomaly);

  // Radar data for baseline comparison
  const radarData = baselineData.map(b => ({
    feature: b.feature,
    baseline: Math.round(b.baseline),
    current: Math.round(b.current),
  }));

  return (
    <motion.div variants={container} initial="hidden" animate="show" className="anomaly-page">
      <motion.div variants={item}>
        <h1 className="page-title">Anomaly Detection</h1>
        <p className="page-subtitle">Threshold-based & K-Means clustering anomaly detection engine</p>
      </motion.div>

      {/* Detection Status Cards */}
      <motion.div variants={item} className="grid-4" style={{ marginTop: 24 }}>
        <div className="glass-card stat-card glass-card-glow">
          <div className="stat-icon green">
            <ShieldCheck size={22} />
          </div>
          <div className="stat-info">
            <div className="stat-label">Engine Status</div>
            <div className="detection-status-active">
              <span className="status-dot active"></span> Active
            </div>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon amber">
            <ShieldAlert size={22} />
          </div>
          <div className="stat-info">
            <div className="stat-label">Total Anomalies (24h)</div>
            <div className="stat-value">{totalAnomalies}</div>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon blue">
            <Target size={22} />
          </div>
          <div className="stat-info">
            <div className="stat-label">Peak Hour</div>
            <div className="stat-value">{peakHour.time}</div>
          </div>
        </div>
        <div className="glass-card stat-card">
          <div className="stat-icon purple">
            <Crosshair size={22} />
          </div>
          <div className="stat-info">
            <div className="stat-label">Clusters Identified</div>
            <div className="stat-value">4</div>
          </div>
        </div>
      </motion.div>

      {/* Timeline + Baseline */}
      <motion.div variants={item} className="grid-2" style={{ marginTop: 20 }}>
        {/* Anomaly Timeline */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">
              <BarChart3 size={16} style={{ marginRight: 8 }} />
              Anomaly Timeline (24h)
            </span>
          </div>
          <ResponsiveContainer width="100%" height={280}>
            <BarChart data={timelineData}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(100,120,160,0.1)" />
              <XAxis dataKey="time" tick={{ fill: '#8892a4', fontSize: 10 }} tickLine={false} axisLine={false} interval={2} />
              <YAxis tick={{ fill: '#8892a4', fontSize: 11 }} tickLine={false} axisLine={false} width={35} />
              <Tooltip
                contentStyle={{
                  background: 'rgba(12, 18, 34, 0.95)',
                  border: '1px solid rgba(100,120,160,0.2)',
                  borderRadius: 8,
                  color: '#e2e8f0',
                  fontSize: 12,
                }}
              />
              <ReferenceLine y={10} stroke="#ffaa00" strokeDasharray="5 5" label={{ value: 'Threshold', fill: '#ffaa00', fontSize: 11 }} />
              <Bar dataKey="anomalies" radius={[4, 4, 0, 0]}>
                {timelineData.map((entry, index) => (
                  <motion.rect
                    key={index}
                    fill={entry.anomalies > 10 ? '#ff4466' : '#00d4ff'}
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Baseline Comparison Radar */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">
              <Zap size={16} style={{ marginRight: 8 }} />
              Baseline vs Current Traffic
            </span>
          </div>
          <ResponsiveContainer width="100%" height={280}>
            <RadarChart data={radarData}>
              <PolarGrid stroke="rgba(100,120,160,0.15)" />
              <PolarAngleAxis dataKey="feature" tick={{ fill: '#8892a4', fontSize: 11 }} />
              <PolarRadiusAxis tick={{ fill: '#8892a4', fontSize: 10 }} />
              <Radar name="Baseline" dataKey="baseline" stroke="#a855f7" fill="#a855f7" fillOpacity={0.15} strokeWidth={2} />
              <Radar name="Current" dataKey="current" stroke="#00d4ff" fill="#00d4ff" fillOpacity={0.15} strokeWidth={2} />
              <Tooltip
                contentStyle={{
                  background: 'rgba(12, 18, 34, 0.95)',
                  border: '1px solid rgba(100,120,160,0.2)',
                  borderRadius: 8,
                  color: '#e2e8f0',
                  fontSize: 12,
                }}
              />
            </RadarChart>
          </ResponsiveContainer>
        </div>
      </motion.div>

      {/* K-Means Cluster View + Baseline Table */}
      <motion.div variants={item} className="grid-2" style={{ marginTop: 20 }}>
        {/* Cluster Scatter */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">K-Means Cluster Visualization</span>
            <div className="chart-legend">
              <span className="legend-item"><span className="legend-dot" style={{ background: '#00d4ff' }}></span>Normal</span>
              <span className="legend-item"><span className="legend-dot" style={{ background: '#ff4466' }}></span>Anomalous</span>
            </div>
          </div>
          <ResponsiveContainer width="100%" height={300}>
            <ScatterChart>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(100,120,160,0.1)" />
              <XAxis type="number" dataKey="x" name="Feature 1" tick={{ fill: '#8892a4', fontSize: 11 }} tickLine={false} axisLine={false} domain={[0, 100]} />
              <YAxis type="number" dataKey="y" name="Feature 2" tick={{ fill: '#8892a4', fontSize: 11 }} tickLine={false} axisLine={false} domain={[0, 100]} />
              <ZAxis range={[30, 50]} />
              <Tooltip
                contentStyle={{
                  background: 'rgba(12, 18, 34, 0.95)',
                  border: '1px solid rgba(100,120,160,0.2)',
                  borderRadius: 8,
                  color: '#e2e8f0',
                  fontSize: 12,
                }}
                formatter={(value, name) => [value.toFixed(1), name]}
              />
              <Scatter name="Normal Traffic" data={normalClusters} fill="#00d4ff" fillOpacity={0.7} />
              <Scatter name="Anomalous Traffic" data={anomalyClusters} fill="#ff4466" fillOpacity={0.9} />
            </ScatterChart>
          </ResponsiveContainer>
        </div>

        {/* Baseline Stats Table */}
        <div className="glass-card chart-container">
          <div className="chart-header">
            <span className="chart-title">Feature Baseline Comparison</span>
          </div>
          <table className="data-table">
            <thead>
              <tr>
                <th>Feature</th>
                <th>Baseline (μ)</th>
                <th>Current</th>
                <th>Std Dev (σ)</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {baselineData.map((b, i) => {
                const deviation = Math.abs(b.current - b.baseline);
                const isAnomalous = deviation > b.stdDev * 2;
                return (
                  <tr key={i}>
                    <td style={{ fontFamily: 'Inter', fontWeight: 500 }}>{b.feature}</td>
                    <td>{b.baseline.toFixed(1)}</td>
                    <td style={{ color: isAnomalous ? 'var(--accent-red)' : 'var(--accent-green)' }}>
                      {b.current.toFixed(1)}
                    </td>
                    <td>±{b.stdDev.toFixed(1)}</td>
                    <td>
                      <span className={`badge ${isAnomalous ? 'critical' : 'success'}`}>
                        {isAnomalous ? 'Deviation' : 'Normal'}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <div className="baseline-note">
            <p>Anomaly flagged when current value exceeds <strong>μ ± 2σ</strong> from baseline.</p>
          </div>
        </div>
      </motion.div>
    </motion.div>
  );
}
