import { useState } from 'react';
import { motion } from 'framer-motion';
import { Settings as SettingsIcon, Save, RotateCcw, Shield, Bell, Database, Info, Monitor } from 'lucide-react';
import './Settings.css';

const container = {
  hidden: { opacity: 0 },
  show: { opacity: 1, transition: { staggerChildren: 0.08 } },
};

const item = {
  hidden: { opacity: 0, y: 20 },
  show: { opacity: 1, y: 0, transition: { duration: 0.4 } },
};

export default function Settings() {
  const [thresholds, setThresholds] = useState({
    packetRate: 2000,
    byteSize: 1500,
    connectionCount: 500,
    synRatio: 0.7,
    stdDevMultiplier: 2.0,
  });

  const [notifications, setNotifications] = useState({
    email: true,
    console: true,
    fileLog: true,
    emailAddress: 'admin@iilm.edu',
    alertCooldown: 60,
  });

  const [saved, setSaved] = useState(false);

  const handleSave = () => {
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  const handleReset = () => {
    setThresholds({
      packetRate: 2000,
      byteSize: 1500,
      connectionCount: 500,
      synRatio: 0.7,
      stdDevMultiplier: 2.0,
    });
    setNotifications({
      email: true,
      console: true,
      fileLog: true,
      emailAddress: 'admin@iilm.edu',
      alertCooldown: 60,
    });
  };

  return (
    <motion.div variants={container} initial="hidden" animate="show" className="settings-page">
      <motion.div variants={item} className="page-header-row">
        <div>
          <h1 className="page-title">Settings</h1>
          <p className="page-subtitle">Configure detection thresholds, notifications, and system preferences</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={handleReset}>
            <RotateCcw size={16} /> Reset
          </button>
          <button className="btn btn-primary" onClick={handleSave}>
            <Save size={16} /> {saved ? 'Saved ✓' : 'Save Changes'}
          </button>
        </div>
      </motion.div>

      <div className="settings-grid">
        {/* Detection Thresholds */}
        <motion.div variants={item} className="glass-card settings-section">
          <div className="settings-section-header">
            <Shield size={20} className="settings-section-icon" />
            <div>
              <h2 className="section-title" style={{ marginBottom: 0 }}>Detection Thresholds</h2>
              <p className="settings-section-desc">Configure anomaly detection sensitivity</p>
            </div>
          </div>

          <div className="settings-fields">
            <div className="settings-field">
              <label className="field-label">Max Packet Rate (pps)</label>
              <div className="field-input-row">
                <input
                  type="range"
                  min="500"
                  max="5000"
                  value={thresholds.packetRate}
                  onChange={e => setThresholds({ ...thresholds, packetRate: Number(e.target.value) })}
                  className="slider-input"
                />
                <span className="slider-value mono">{thresholds.packetRate}</span>
              </div>
              <p className="field-hint">Packets/sec above this will trigger an alert</p>
            </div>

            <div className="settings-field">
              <label className="field-label">Max Byte Size (bytes)</label>
              <div className="field-input-row">
                <input
                  type="range"
                  min="500"
                  max="3000"
                  value={thresholds.byteSize}
                  onChange={e => setThresholds({ ...thresholds, byteSize: Number(e.target.value) })}
                  className="slider-input"
                />
                <span className="slider-value mono">{thresholds.byteSize}</span>
              </div>
              <p className="field-hint">Average byte size threshold for anomaly flag</p>
            </div>

            <div className="settings-field">
              <label className="field-label">Max Connections</label>
              <div className="field-input-row">
                <input
                  type="range"
                  min="100"
                  max="2000"
                  value={thresholds.connectionCount}
                  onChange={e => setThresholds({ ...thresholds, connectionCount: Number(e.target.value) })}
                  className="slider-input"
                />
                <span className="slider-value mono">{thresholds.connectionCount}</span>
              </div>
              <p className="field-hint">Concurrent connections before triggering alert</p>
            </div>

            <div className="settings-field">
              <label className="field-label">SYN Ratio Threshold</label>
              <div className="field-input-row">
                <input
                  type="range"
                  min="0.1"
                  max="1.0"
                  step="0.05"
                  value={thresholds.synRatio}
                  onChange={e => setThresholds({ ...thresholds, synRatio: Number(e.target.value) })}
                  className="slider-input"
                />
                <span className="slider-value mono">{thresholds.synRatio}</span>
              </div>
              <p className="field-hint">High SYN ratio indicates SYN flood attack</p>
            </div>

            <div className="settings-field">
              <label className="field-label">Std Dev Multiplier (σ)</label>
              <div className="field-input-row">
                <input
                  type="range"
                  min="1.0"
                  max="4.0"
                  step="0.1"
                  value={thresholds.stdDevMultiplier}
                  onChange={e => setThresholds({ ...thresholds, stdDevMultiplier: Number(e.target.value) })}
                  className="slider-input"
                />
                <span className="slider-value mono">{thresholds.stdDevMultiplier}σ</span>
              </div>
              <p className="field-hint">Values beyond μ ± Nσ are flagged as anomalies</p>
            </div>
          </div>
        </motion.div>

        {/* Notification Settings */}
        <motion.div variants={item} className="glass-card settings-section">
          <div className="settings-section-header">
            <Bell size={20} className="settings-section-icon" />
            <div>
              <h2 className="section-title" style={{ marginBottom: 0 }}>Notifications</h2>
              <p className="settings-section-desc">Alert notification preferences</p>
            </div>
          </div>

          <div className="settings-fields">
            <div className="settings-field">
              <div className="toggle-row">
                <div>
                  <label className="field-label">Email Alerts</label>
                  <p className="field-hint">Send alerts via email</p>
                </div>
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={notifications.email}
                    onChange={e => setNotifications({ ...notifications, email: e.target.checked })}
                  />
                  <span className="toggle-slider"></span>
                </label>
              </div>
            </div>

            {notifications.email && (
              <div className="settings-field">
                <label className="field-label">Email Address</label>
                <input
                  type="email"
                  value={notifications.emailAddress}
                  onChange={e => setNotifications({ ...notifications, emailAddress: e.target.value })}
                  className="text-input"
                />
              </div>
            )}

            <div className="settings-field">
              <div className="toggle-row">
                <div>
                  <label className="field-label">Console Alerts</label>
                  <p className="field-hint">Print alerts to system console</p>
                </div>
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={notifications.console}
                    onChange={e => setNotifications({ ...notifications, console: e.target.checked })}
                  />
                  <span className="toggle-slider"></span>
                </label>
              </div>
            </div>

            <div className="settings-field">
              <div className="toggle-row">
                <div>
                  <label className="field-label">File Logging</label>
                  <p className="field-hint">Log all alerts to anomaly_log.csv</p>
                </div>
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={notifications.fileLog}
                    onChange={e => setNotifications({ ...notifications, fileLog: e.target.checked })}
                  />
                  <span className="toggle-slider"></span>
                </label>
              </div>
            </div>

            <div className="settings-field">
              <label className="field-label">Alert Cooldown (seconds)</label>
              <div className="field-input-row">
                <input
                  type="range"
                  min="10"
                  max="300"
                  value={notifications.alertCooldown}
                  onChange={e => setNotifications({ ...notifications, alertCooldown: Number(e.target.value) })}
                  className="slider-input"
                />
                <span className="slider-value mono">{notifications.alertCooldown}s</span>
              </div>
              <p className="field-hint">Minimum time between duplicate alerts</p>
            </div>
          </div>
        </motion.div>

        {/* System Information */}
        <motion.div variants={item} className="glass-card settings-section">
          <div className="settings-section-header">
            <Info size={20} className="settings-section-icon" />
            <div>
              <h2 className="section-title" style={{ marginBottom: 0 }}>System Information</h2>
              <p className="settings-section-desc">Project and model details</p>
            </div>
          </div>

          <div className="info-grid">
            <div className="info-item">
              <span className="info-label">Project</span>
              <span className="info-value">Anomaly-Based Network Traffic Monitoring</span>
            </div>
            <div className="info-item">
              <span className="info-label">Course Code</span>
              <span className="info-value mono">BTP2CSE315</span>
            </div>
            <div className="info-item">
              <span className="info-label">Institution</span>
              <span className="info-value">IILM University, Greater Noida</span>
            </div>
            <div className="info-item">
              <span className="info-label">Year</span>
              <span className="info-value mono">2025–26</span>
            </div>
            <div className="info-item">
              <span className="info-label">Detection Methods</span>
              <span className="info-value">Threshold-Based + K-Means Clustering</span>
            </div>
            <div className="info-item">
              <span className="info-label">ML Framework</span>
              <span className="info-value">Scikit-learn</span>
            </div>
            <div className="info-item">
              <span className="info-label">Backend</span>
              <span className="info-value">Python 3.10+ (Scapy, Pandas, NumPy)</span>
            </div>
            <div className="info-item">
              <span className="info-label">Dataset</span>
              <span className="info-value">CICIDS2017 / KDD Cup</span>
            </div>
            <div className="info-item">
              <span className="info-label">Dashboard</span>
              <span className="info-value">React + Vite (Recharts)</span>
            </div>
            <div className="info-item">
              <span className="info-label">Version</span>
              <span className="info-value mono">v1.0.0</span>
            </div>
          </div>
        </motion.div>

        {/* Project Phases */}
        <motion.div variants={item} className="glass-card settings-section">
          <div className="settings-section-header">
            <Monitor size={20} className="settings-section-icon" />
            <div>
              <h2 className="section-title" style={{ marginBottom: 0 }}>Project Phases</h2>
              <p className="settings-section-desc">Development timeline overview</p>
            </div>
          </div>

          <div className="phases-list">
            {[
              { phase: 'Phase 1', desc: 'Environment Setup & Data Collection', weeks: 'Week 1–2', progress: 100 },
              { phase: 'Phase 2', desc: 'Data Preprocessing & Feature Extraction', weeks: 'Week 3–4', progress: 100 },
              { phase: 'Phase 3', desc: 'Baseline Modeling & Anomaly Detection', weeks: 'Week 5–6', progress: 85 },
              { phase: 'Phase 4', desc: 'Alert System & Dashboard', weeks: 'Week 7–8', progress: 70 },
              { phase: 'Phase 5', desc: 'Testing, Evaluation & Documentation', weeks: 'Week 9–10', progress: 30 },
            ].map((p, i) => (
              <div key={i} className="phase-item">
                <div className="phase-header">
                  <span className="phase-name">{p.phase}</span>
                  <span className="phase-weeks mono">{p.weeks}</span>
                </div>
                <span className="phase-desc">{p.desc}</span>
                <div className="phase-progress-row">
                  <div className="progress-bar">
                    <div
                      className={`progress-fill ${p.progress === 100 ? 'green' : p.progress > 50 ? 'blue' : 'amber'}`}
                      style={{ width: `${p.progress}%` }}
                    ></div>
                  </div>
                  <span className="phase-pct mono">{p.progress}%</span>
                </div>
              </div>
            ))}
          </div>
        </motion.div>
      </div>
    </motion.div>
  );
}
