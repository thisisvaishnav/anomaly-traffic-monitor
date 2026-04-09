"""
alerts.py — Alert & Logging Module
=====================================
Generates alerts for detected anomalies, logs them to file/console,
and provides alert management functionality.

Part of: Anomaly-Based Network Traffic Monitoring System
Course: BTP2CSE315 | IILM University | 2025-26
"""

import os
import csv
import json
import logging
from datetime import datetime
from collections import deque

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(BASE_DIR, 'logs')


class AlertSeverity:
    """Alert severity levels."""
    CRITICAL = 'critical'
    WARNING = 'warning'
    INFO = 'info'


class Alert:
    """Represents a single anomaly alert."""

    _counter = 0

    def __init__(self, alert_type, source_ip, target_ip=None, protocol=None,
                 severity=AlertSeverity.WARNING, description=None,
                 anomaly_score=0.0, packet_count=0, detection_method='combined'):
        Alert._counter += 1
        self.id = f"ALT-{Alert._counter:04d}"
        self.timestamp = datetime.now()
        self.alert_type = alert_type
        self.source_ip = source_ip
        self.target_ip = target_ip or 'N/A'
        self.protocol = protocol or 'N/A'
        self.severity = severity
        self.description = description or f"{alert_type} detected from {source_ip}"
        self.anomaly_score = anomaly_score
        self.packet_count = packet_count
        self.detection_method = detection_method
        self.resolved = False
        self.resolved_at = None

    def resolve(self):
        """Mark alert as resolved."""
        self.resolved = True
        self.resolved_at = datetime.now()

    def to_dict(self):
        """Convert alert to dictionary."""
        return {
            'id': self.id,
            'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            'alert_type': self.alert_type,
            'source_ip': self.source_ip,
            'target_ip': self.target_ip,
            'protocol': self.protocol,
            'severity': self.severity,
            'description': self.description,
            'anomaly_score': round(self.anomaly_score, 4),
            'packet_count': self.packet_count,
            'detection_method': self.detection_method,
            'resolved': self.resolved,
            'resolved_at': self.resolved_at.strftime('%Y-%m-%d %H:%M:%S') if self.resolved_at else None,
        }

    def __repr__(self):
        return (f"Alert(id={self.id}, type={self.alert_type}, "
                f"severity={self.severity}, src={self.source_ip})")


class AlertManager:
    """
    Manages alert generation, logging, and history.

    Features:
    - Generate alerts from detection results
    - Log to CSV file, console, and JSON
    - Alert cooldown to prevent duplicate flooding
    - Alert history with search/filter
    - Statistics and summary
    """

    def __init__(self, log_to_file=True, log_to_console=True,
                 cooldown_seconds=60, max_history=1000):
        """
        Args:
            log_to_file (bool): Whether to log alerts to CSV file.
            log_to_console (bool): Whether to print alerts to console.
            cooldown_seconds (int): Minimum seconds between alerts for same source IP + type.
            max_history (int): Maximum alerts to keep in memory.
        """
        self.log_to_file = log_to_file
        self.log_to_console = log_to_console
        self.cooldown_seconds = cooldown_seconds
        self.max_history = max_history

        self.alerts = deque(maxlen=max_history)
        self.cooldown_tracker = {}  # (src_ip, type) → last alert time

        # Setup log file
        os.makedirs(LOG_DIR, exist_ok=True)
        self.log_filepath = os.path.join(LOG_DIR, 'anomaly_alerts.csv')
        self._init_log_file()

    def _init_log_file(self):
        """Initialize the CSV log file with headers if it doesn't exist."""
        if not os.path.exists(self.log_filepath):
            with open(self.log_filepath, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow([
                    'id', 'timestamp', 'alert_type', 'source_ip', 'target_ip',
                    'protocol', 'severity', 'description', 'anomaly_score',
                    'packet_count', 'detection_method', 'resolved'
                ])
            logger.info(f"Created alert log file: {self.log_filepath}")

    def _check_cooldown(self, source_ip, alert_type):
        """Check if alert is within cooldown period."""
        key = (source_ip, alert_type)
        if key in self.cooldown_tracker:
            elapsed = (datetime.now() - self.cooldown_tracker[key]).total_seconds()
            if elapsed < self.cooldown_seconds:
                return False  # Still in cooldown
        return True  # OK to alert

    def generate_alert(self, alert_type, source_ip, target_ip=None,
                        protocol=None, severity=None, description=None,
                        anomaly_score=0.0, packet_count=0,
                        detection_method='combined'):
        """
        Generate a new alert.

        Args:
            alert_type (str): Type of attack/anomaly (e.g., 'DoS', 'Port Scan').
            source_ip (str): Source IP address.
            target_ip (str): Target IP address.
            protocol (str): Network protocol.
            severity (str): Alert severity. Auto-determined if None.
            description (str): Alert description.
            anomaly_score (float): Anomaly score [0, 1].
            packet_count (int): Number of packets involved.
            detection_method (str): Detection method used.

        Returns:
            Alert or None: Generated alert (None if suppressed by cooldown).
        """
        # Check cooldown
        if not self._check_cooldown(source_ip, alert_type):
            return None

        # Auto-determine severity based on anomaly score
        if severity is None:
            if anomaly_score > 0.8 or alert_type in ('DDoS', 'SYN Flood'):
                severity = AlertSeverity.CRITICAL
            elif anomaly_score > 0.5 or alert_type in ('DoS', 'Brute Force'):
                severity = AlertSeverity.WARNING
            else:
                severity = AlertSeverity.INFO

        # Create alert
        alert = Alert(
            alert_type=alert_type,
            source_ip=source_ip,
            target_ip=target_ip,
            protocol=protocol,
            severity=severity,
            description=description,
            anomaly_score=anomaly_score,
            packet_count=packet_count,
            detection_method=detection_method,
        )

        # Store
        self.alerts.append(alert)
        self.cooldown_tracker[(source_ip, alert_type)] = datetime.now()

        # Log
        if self.log_to_console:
            self._log_console(alert)

        if self.log_to_file:
            self._log_file(alert)

        return alert

    def generate_alerts_from_results(self, detection_results, traffic_df):
        """
        Generate alerts from detection results and original traffic data.

        Args:
            detection_results (dict): Results from AnomalyDetector.detect().
            traffic_df (pd.DataFrame): Original traffic data with IP info.

        Returns:
            list: Generated alerts.
        """
        generated = []
        predictions = detection_results.get('predictions', [])
        scores = detection_results.get('anomaly_scores', [])

        for i, pred in enumerate(predictions):
            if pred == 'attack':
                # Get traffic info from DataFrame
                row = traffic_df.iloc[i] if i < len(traffic_df) else {}

                src_ip = row.get('src_ip', 'unknown') if hasattr(row, 'get') else getattr(row, 'src_ip', 'unknown')
                dst_ip = row.get('dst_ip', 'unknown') if hasattr(row, 'get') else getattr(row, 'dst_ip', 'unknown')
                protocol = row.get('protocol', 'unknown') if hasattr(row, 'get') else getattr(row, 'protocol', 'unknown')
                attack_type = row.get('attack_type', 'Unknown Anomaly') if hasattr(row, 'get') else getattr(row, 'attack_type', 'Unknown Anomaly')
                pkt_count = row.get('packet_count', 0) if hasattr(row, 'get') else getattr(row, 'packet_count', 0)

                score = float(scores[i]) if i < len(scores) else 0.0

                alert = self.generate_alert(
                    alert_type=str(attack_type),
                    source_ip=str(src_ip),
                    target_ip=str(dst_ip),
                    protocol=str(protocol),
                    anomaly_score=score,
                    packet_count=int(pkt_count) if pkt_count else 0,
                )

                if alert:
                    generated.append(alert)

        logger.info(f"Generated {len(generated)} alerts from {detection_results.get('total_anomalous', 0)} detections")
        return generated

    def _log_console(self, alert):
        """Print alert to console with formatting."""
        severity_icons = {
            AlertSeverity.CRITICAL: '🔴',
            AlertSeverity.WARNING: '🟡',
            AlertSeverity.INFO: '🔵',
        }
        icon = severity_icons.get(alert.severity, '⚪')

        print(f"\n{icon} [{alert.severity.upper()}] {alert.id} — {alert.alert_type}")
        print(f"   Source: {alert.source_ip} → {alert.target_ip}")
        print(f"   Protocol: {alert.protocol} | Score: {alert.anomaly_score:.4f}")
        print(f"   {alert.description}")
        print(f"   Time: {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")

    def _log_file(self, alert):
        """Append alert to CSV log file."""
        try:
            with open(self.log_filepath, 'a', newline='') as f:
                writer = csv.writer(f)
                writer.writerow([
                    alert.id, alert.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
                    alert.alert_type, alert.source_ip, alert.target_ip,
                    alert.protocol, alert.severity, alert.description,
                    alert.anomaly_score, alert.packet_count,
                    alert.detection_method, alert.resolved,
                ])
        except Exception as e:
            logger.error(f"Failed to write alert to log: {e}")

    def get_alerts(self, severity=None, alert_type=None, resolved=None, limit=50):
        """
        Get filtered alert history.

        Args:
            severity (str): Filter by severity.
            alert_type (str): Filter by alert type.
            resolved (bool): Filter by resolution status.
            limit (int): Maximum alerts to return.

        Returns:
            list: Filtered alerts as dicts.
        """
        filtered = list(self.alerts)

        if severity:
            filtered = [a for a in filtered if a.severity == severity]

        if alert_type:
            filtered = [a for a in filtered if a.alert_type == alert_type]

        if resolved is not None:
            filtered = [a for a in filtered if a.resolved == resolved]

        # Sort by timestamp descending (newest first)
        filtered.sort(key=lambda a: a.timestamp, reverse=True)

        return [a.to_dict() for a in filtered[:limit]]

    def get_statistics(self):
        """
        Get alert statistics summary.

        Returns:
            dict: Alert statistics.
        """
        all_alerts = list(self.alerts)

        stats = {
            'total_alerts': len(all_alerts),
            'severity_counts': {
                AlertSeverity.CRITICAL: sum(1 for a in all_alerts if a.severity == AlertSeverity.CRITICAL),
                AlertSeverity.WARNING: sum(1 for a in all_alerts if a.severity == AlertSeverity.WARNING),
                AlertSeverity.INFO: sum(1 for a in all_alerts if a.severity == AlertSeverity.INFO),
            },
            'resolved_count': sum(1 for a in all_alerts if a.resolved),
            'unresolved_count': sum(1 for a in all_alerts if not a.resolved),
            'type_counts': {},
            'top_sources': {},
        }

        # Count by type
        for a in all_alerts:
            stats['type_counts'][a.alert_type] = stats['type_counts'].get(a.alert_type, 0) + 1
            stats['top_sources'][a.source_ip] = stats['top_sources'].get(a.source_ip, 0) + 1

        # Sort top sources
        stats['top_sources'] = dict(
            sorted(stats['top_sources'].items(), key=lambda x: x[1], reverse=True)[:10]
        )

        return stats

    def resolve_alert(self, alert_id):
        """
        Resolve an alert by ID.

        Args:
            alert_id (str): Alert ID to resolve.

        Returns:
            bool: True if alert was found and resolved.
        """
        for alert in self.alerts:
            if alert.id == alert_id:
                alert.resolve()
                logger.info(f"Alert {alert_id} resolved")
                return True
        return False

    def export_json(self, filepath=None):
        """
        Export all alerts to JSON file.

        Args:
            filepath (str): Output path.

        Returns:
            str: Path to exported file.
        """
        if filepath is None:
            filepath = os.path.join(LOG_DIR, 'alerts_export.json')

        data = {
            'exported_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'total_alerts': len(self.alerts),
            'alerts': [a.to_dict() for a in self.alerts],
            'statistics': self.get_statistics(),
        }

        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)

        logger.info(f"Exported {len(self.alerts)} alerts → {filepath}")
        return filepath


# =============================================================================
# CLI Entry Point
# =============================================================================
if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='Alert & Logging Module')
    parser.add_argument('--demo', action='store_true', help='Run demo with sample alerts')
    parser.add_argument('--export', help='Export alerts to JSON file')

    args = parser.parse_args()

    if args.demo:
        manager = AlertManager(cooldown_seconds=0)

        # Generate sample alerts
        sample_alerts = [
            ('DoS', '45.33.32.156', '10.0.0.5', 'TCP', 0.85, 5000),
            ('DDoS', '185.220.101.33', '10.0.0.1', 'TCP', 0.95, 15000),
            ('Port Scan', '91.240.118.172', '10.0.0.10', 'TCP', 0.4, 200),
            ('SYN Flood', '23.129.64.210', '10.0.0.3', 'TCP', 0.92, 25000),
            ('DNS Amplification', '104.244.78.55', '10.0.0.7', 'DNS', 0.7, 3000),
            ('Brute Force', '78.46.89.102', '10.0.0.2', 'SSH', 0.6, 500),
        ]

        for attack_type, src, dst, proto, score, pkts in sample_alerts:
            manager.generate_alert(
                alert_type=attack_type,
                source_ip=src,
                target_ip=dst,
                protocol=proto,
                anomaly_score=score,
                packet_count=pkts,
            )

        # Print statistics
        stats = manager.get_statistics()
        print(f"\n{'='*50}")
        print(f"  ALERT STATISTICS")
        print(f"{'='*50}")
        print(f"  Total: {stats['total_alerts']}")
        print(f"  Critical: {stats['severity_counts']['critical']}")
        print(f"  Warning:  {stats['severity_counts']['warning']}")
        print(f"  Info:     {stats['severity_counts']['info']}")
        print(f"\n  Attack Types: {stats['type_counts']}")
        print(f"  Top Sources:  {stats['top_sources']}")

        if args.export:
            manager.export_json(args.export)
        else:
            manager.export_json()
