import { useState, useEffect } from 'react';
import { Search, Bell, Shield } from 'lucide-react';
import './TopBar.css';

export default function TopBar() {
  const [time, setTime] = useState(new Date());

  useEffect(() => {
    const timer = setInterval(() => setTime(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div className="search-box">
          <Search size={16} className="search-icon" />
          <input type="text" placeholder="Search traffic, alerts, IPs..." className="search-input" />
        </div>
      </div>

      <div className="topbar-right">
        <div className="topbar-time mono">
          {time.toLocaleTimeString('en-US', { hour12: false })}
        </div>
        
        <div className="topbar-divider"></div>

        <button className="topbar-icon-btn" aria-label="Notifications">
          <Bell size={18} />
          <span className="notification-badge">3</span>
        </button>

        <button className="topbar-icon-btn" aria-label="Security status">
          <Shield size={18} />
        </button>

        <div className="topbar-divider"></div>

        <div className="topbar-user">
          <div className="user-avatar">AD</div>
          <div className="user-info">
            <span className="user-name">Admin</span>
            <span className="user-role">Network Engineer</span>
          </div>
        </div>
      </div>
    </header>
  );
}
