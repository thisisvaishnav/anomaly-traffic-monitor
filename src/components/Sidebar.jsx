import { NavLink } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  LayoutDashboard,
  Activity,
  ShieldAlert,
  Bell,
  Settings,
  ChevronLeft,
  ChevronRight,
  Network,
} from 'lucide-react';
import './Sidebar.css';

const navItems = [
  { path: '/', icon: LayoutDashboard, label: 'Dashboard' },
  { path: '/traffic', icon: Activity, label: 'Traffic Monitor' },
  { path: '/anomaly', icon: ShieldAlert, label: 'Anomaly Detection' },
  { path: '/alerts', icon: Bell, label: 'Alerts & Logs' },
  { path: '/settings', icon: Settings, label: 'Settings' },
];

export default function Sidebar({ collapsed, onToggle }) {
  return (
    <motion.aside
      className={`sidebar ${collapsed ? 'collapsed' : ''}`}
      animate={{ width: collapsed ? 72 : 260 }}
      transition={{ duration: 0.25, ease: 'easeInOut' }}
    >
      <div className="sidebar-header">
        <div className="sidebar-logo">
          <div className="logo-icon">
            <Network size={24} />
          </div>
          {!collapsed && (
            <motion.div
              className="logo-text"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
            >
              <span className="logo-title">NetGuard</span>
              <span className="logo-sub">Anomaly Monitor</span>
            </motion.div>
          )}
        </div>
        <button className="sidebar-toggle" onClick={onToggle} aria-label="Toggle sidebar">
          {collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}
        </button>
      </div>

      <nav className="sidebar-nav">
        {navItems.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
            end={item.path === '/'}
          >
            <item.icon size={20} className="nav-icon" />
            {!collapsed && <span className="nav-label">{item.label}</span>}
            {({ isActive }) => isActive && !collapsed && (
              <motion.div className="nav-active-bar" layoutId="activeBar" />
            )}
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-footer">
        {!collapsed && (
          <div className="sidebar-status">
            <span className="status-dot active"></span>
            <span className="status-text">System Active</span>
          </div>
        )}
      </div>
    </motion.aside>
  );
}
