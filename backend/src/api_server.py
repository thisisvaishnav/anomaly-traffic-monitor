"""
api_server.py — Flask REST API Server
========================================
Connects the Python backend to the React frontend dashboard.
Serves real-time traffic data, anomaly detection results, alerts,
and system health via REST endpoints.

Part of: Anomaly-Based Network Traffic Monitoring System
Course: BTP2CSE315 | IILM University | 2025-26
"""

import os
import sys
import json
import logging
import threading
import time
import numpy as np
import pandas as pd
from datetime import datetime

from flask import Flask, jsonify, request
from flask_cors import CORS

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from capture import (
    generate_sample_data,
    PacketCapture,
    get_default_capture_interface,
    packet_dataframe_to_flows,
    SCAPY_AVAILABLE,
)
from preprocess import preprocess_pipeline, preprocess_from_dataframe
from detect import AnomalyDetector
from alerts import AlertManager, AlertSeverity

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, 'data')
PROCESSED_DIR = os.path.join(DATA_DIR, 'processed')
BASELINE_DIR = os.path.join(DATA_DIR, 'baseline')

capture_stop_event = threading.Event()
state_lock = threading.Lock()

# =============================================================================
# Initialize Flask
# =============================================================================
app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

# =============================================================================
# Global State
# =============================================================================
state = {
    'detector': None,
    'preprocessor': None,
    'alert_manager': AlertManager(cooldown_seconds=10),
    'traffic_df': None,
    'feature_matrix': None,
    'feature_names': None,
    'labels': None,
    'detection_results': None,
    'metrics': None,
    'is_initialized': False,
    'system_start': datetime.now(),

    # Settings
    'settings': {
        'sigma_multiplier': 2.0,
        'n_clusters': 4,
        'packet_rate_threshold': 2000,
        'byte_size_threshold': 1500,
        'connection_threshold': 500,
        'syn_ratio_threshold': 0.7,
        'alert_cooldown': 60,
        'email_alerts': True,
        'console_alerts': True,
        'file_logging': True,
    },
    'capture': {
        'live_enabled': False,
        'running': False,
        'interface': None,
        'source': 'sample',
        'last_batch_packets': 0,
        'last_batch_flows': 0,
        'last_error': None,
        'last_update': None,
    },
}


def _train_detector_from_arrays(X, features, labels):
    """Train detector on full X; uses 70% split for fitting (same as original)."""
    detector = AnomalyDetector(
        sigma_multiplier=state['settings']['sigma_multiplier'],
        n_clusters=state['settings']['n_clusters'],
    )
    np.random.seed(42)
    n = len(X)
    indices = np.random.permutation(n)
    split = int(0.7 * n)
    X_train = X[indices[:split]]
    labels_train = labels[indices[:split]] if labels is not None else None
    detector.train(X_train, features, labels_train)
    return detector


def _run_detection_and_alerts(preprocessor, detector, X, features, labels, max_alert_rows=50):
    """Run combined detect, metrics, and seed alerts; mutates state detector fields."""
    results = detector.detect(X, features)
    metrics = None
    if labels is not None:
        metrics = detector.evaluate(results['predictions'], labels)

    alert_df = preprocessor.feature_df
    if alert_df is not None and len(alert_df) > 0:
        anomaly_indices = np.where(results['is_anomalous'])[0][:max_alert_rows]
        for idx in anomaly_indices:
            if idx < len(alert_df):
                row = alert_df.iloc[idx]
                state['alert_manager'].generate_alert(
                    alert_type=str(getattr(row, 'attack_type', 'Unknown')),
                    source_ip=str(getattr(row, 'src_ip', 'unknown')),
                    target_ip=str(getattr(row, 'dst_ip', 'unknown')),
                    protocol=str(getattr(row, 'protocol', 'unknown')),
                    anomaly_score=float(results['anomaly_scores'][idx]),
                    packet_count=int(getattr(row, 'packet_count', 0)),
                )

    detector.save_model()
    return results, metrics


def bootstrap_from_sample_data():
    """Load or generate sample CSV, preprocess, train detector, and populate state."""
    sample_path = os.path.join(PROCESSED_DIR, 'sample_traffic.csv')
    if not os.path.exists(sample_path):
        logger.info("Generating sample traffic data...")
        generate_sample_data(num_records=5000, attack_ratio=0.15, output_path=sample_path)

    logger.info("Preprocessing sample data...")
    preprocessor, X, features, labels = preprocess_pipeline(sample_path)
    state['preprocessor'] = preprocessor
    state['feature_matrix'] = X
    state['feature_names'] = features
    state['labels'] = labels
    state['traffic_df'] = preprocessor.feature_df

    logger.info("Training anomaly detector (sample)...")
    detector = _train_detector_from_arrays(X, features, labels)
    state['detector'] = detector

    logger.info("Running initial detection...")
    results, metrics = _run_detection_and_alerts(preprocessor, detector, X, features, labels)
    state['detection_results'] = results
    state['metrics'] = metrics

    state['capture']['source'] = 'sample'
    state['is_initialized'] = True
    logger.info("✅ System initialized from sample data.")


def live_wifi_capture_loop():
    """
    Periodically capture IP traffic on the default-route interface (usually your
    active Wi‑Fi NIC). Requires sufficient privileges (e.g. sudo on macOS/Linux).
    """
    iface = os.environ.get('CAPTURE_INTERFACE') or get_default_capture_interface()
    window = int(os.environ.get('CAPTURE_WINDOW_SEC', '12'))
    sleep_between = float(os.environ.get('CAPTURE_INTERVAL_SEC', '2'))
    min_flows = int(os.environ.get('LIVE_CAPTURE_MIN_FLOWS', '20'))

    state['capture']['interface'] = iface
    state['capture']['live_enabled'] = True
    state['capture']['running'] = True
    failed_rounds = 0
    max_fail_before_msg = 12

    logger.info(
        "Live Wi‑Fi capture thread started (iface=%s, window=%ss, min_flows=%s). "
        "Use CAPTURE_INTERFACE to override the NIC.",
        iface or 'default',
        window,
        min_flows,
    )

    while not capture_stop_event.is_set():
        try:
            capturer = PacketCapture(interface=iface)
            packets = capturer.capture_live(duration=window, bpf_filter=None)
            pkt_df = capturer.extract_features(packets)
            flow_df = packet_dataframe_to_flows(pkt_df)

            with state_lock:
                state['capture']['last_batch_packets'] = len(pkt_df)
                state['capture']['last_batch_flows'] = len(flow_df)
                state['capture']['last_error'] = None
                state['capture']['last_update'] = datetime.now().isoformat()

            if len(flow_df) < min_flows:
                failed_rounds += 1
                if failed_rounds % max_fail_before_msg == 0:
                    logger.warning(
                        "Live capture: only %s flows (need %s). Generate traffic or lower "
                        "LIVE_CAPTURE_MIN_FLOWS. If you see permission errors, run the API with sudo.",
                        len(flow_df),
                        min_flows,
                    )
                time.sleep(sleep_between)
                continue

            failed_rounds = 0
            preprocessor, X, features, labels = preprocess_from_dataframe(flow_df)
            detector = _train_detector_from_arrays(X, features, labels)

            with state_lock:
                state['preprocessor'] = preprocessor
                state['feature_matrix'] = X
                state['feature_names'] = features
                state['labels'] = labels
                state['traffic_df'] = preprocessor.feature_df
                state['detector'] = detector
                results, metrics = _run_detection_and_alerts(
                    preprocessor, detector, X, features, labels, max_alert_rows=15
                )
                state['detection_results'] = results
                state['metrics'] = metrics
                state['capture']['source'] = 'live_wifi'
                state['is_initialized'] = True

            logger.info(
                "Live Wi‑Fi batch ingested: %s packets → %s flows; model updated.",
                len(pkt_df),
                len(flow_df),
            )

        except PermissionError as exc:
            failed_rounds += 1
            with state_lock:
                state['capture']['last_error'] = (
                    f"Permission denied ({exc}). On macOS/Linux run: sudo python … api_server.py"
                )
            logger.error(state['capture']['last_error'])
            time.sleep(max(sleep_between, 5))
        except Exception as exc:  # noqa: BLE001
            failed_rounds += 1
            err_msg = str(exc)
            with state_lock:
                state['capture']['last_error'] = err_msg
            logger.error("Live capture error: %s", exc, exc_info=True)
            time.sleep(max(sleep_between, 3))

    state['capture']['running'] = False
    logger.info("Live Wi‑Fi capture thread stopped.")


def initialize_system():
    """Initialize the detection system (sample data, and optionally live Wi‑Fi ingest)."""
    logger.info("Initializing anomaly detection system...")

    try:
        use_live = os.environ.get('USE_LIVE_WIFI_CAPTURE', '').lower() in ('1', 'true', 'yes')

        if use_live and not SCAPY_AVAILABLE:
            logger.warning(
                "USE_LIVE_WIFI_CAPTURE is set but Scapy is not available. Install scapy to enable live capture."
            )

        bootstrap_from_sample_data()

        if use_live and SCAPY_AVAILABLE:
            state['capture']['live_enabled'] = True
            threading.Thread(target=live_wifi_capture_loop, daemon=True).start()

        if use_live and SCAPY_AVAILABLE:
            logger.info(
                "Live Wi‑Fi ingest enabled: traffic from the default-route NIC will replace "
                "the model when LIVE_CAPTURE_MIN_FLOWS is met (see /api/capture/status)."
            )
        else:
            logger.info("✅ System ready (sample data). Set USE_LIVE_WIFI_CAPTURE=1 for live Wi‑Fi NIC capture.")

    except Exception as e:
        logger.error(f"Initialization failed: {e}")
        import traceback
        traceback.print_exc()
        state['is_initialized'] = False


# =============================================================================
# API Routes
# =============================================================================

@app.route('/api/status', methods=['GET'])
def get_status():
    """Get system status."""
    uptime = (datetime.now() - state['system_start']).total_seconds()
    return jsonify({
        'status': 'active' if state['is_initialized'] else 'initializing',
        'uptime': f"{int(uptime // 3600)}h {int((uptime % 3600) // 60)}m {int(uptime % 60)}s",
        'initialized': state['is_initialized'],
        'system_start': state['system_start'].isoformat(),
    })


@app.route('/api/capture/status', methods=['GET'])
def get_capture_status():
    """Live Wi‑Fi / NIC capture status (default route interface = usual egress, e.g. Wi‑Fi)."""
    default_iface = get_default_capture_interface()
    return jsonify({
        'scapy_available': SCAPY_AVAILABLE,
        'live_thread_running': state['capture']['running'],
        'live_enabled_flag': state['capture']['live_enabled'],
        'data_source': state['capture']['source'],
        'resolved_interface': state['capture']['interface'],
        'default_route_interface': default_iface,
        'last_batch_packets': state['capture']['last_batch_packets'],
        'last_batch_flows': state['capture']['last_batch_flows'],
        'last_error': state['capture']['last_error'],
        'last_update': state['capture']['last_update'],
        'env': {
            'USE_LIVE_WIFI_CAPTURE': os.environ.get('USE_LIVE_WIFI_CAPTURE', ''),
            'CAPTURE_INTERFACE': os.environ.get('CAPTURE_INTERFACE', ''),
            'CAPTURE_WINDOW_SEC': os.environ.get('CAPTURE_WINDOW_SEC', '12'),
            'CAPTURE_INTERVAL_SEC': os.environ.get('CAPTURE_INTERVAL_SEC', '2'),
            'LIVE_CAPTURE_MIN_FLOWS': os.environ.get('LIVE_CAPTURE_MIN_FLOWS', '20'),
        },
    })


@app.route('/api/dashboard', methods=['GET'])
def get_dashboard():
    """Get dashboard overview data."""
    if not state['is_initialized']:
        return jsonify({'error': 'System not initialized'}), 503

    results = state['detection_results']
    metrics = state['metrics'] or {}
    alert_stats = state['alert_manager'].get_statistics()
    df = state['traffic_df']

    # Protocol distribution
    protocol_dist = []
    if df is not None and 'protocol' in df.columns:
        counts = df['protocol'].value_counts()
        colors = {'TCP': '#00d4ff', 'UDP': '#00ff88', 'HTTP': '#a855f7',
                  'HTTPS': '#ffaa00', 'DNS': '#ff4466', 'ICMP': '#8892a4',
                  'SSH': '#6366f1', 'FTP': '#ec4899'}
        for proto, count in counts.items():
            protocol_dist.append({
                'name': proto,
                'value': int(count),
                'color': colors.get(proto, '#8892a4'),
            })

    return jsonify({
        'stats': {
            'total_packets': len(df) if df is not None else 0,
            'active_connections': int(np.random.randint(200, 500)),
            'anomalies_detected': results['total_anomalous'] if results else 0,
            'alerts_today': alert_stats['total_alerts'],
        },
        'detection_accuracy': metrics.get('accuracy', 0),
        'false_positive_rate': metrics.get('false_positive_rate', 0),
        'f1_score': metrics.get('f1_score', 0),
        'protocol_distribution': protocol_dist,
        'alert_severity': alert_stats.get('severity_counts', {}),
        'recent_alerts': state['alert_manager'].get_alerts(limit=5),
    })


@app.route('/api/traffic', methods=['GET'])
def get_traffic():
    """Get current traffic data for the traffic monitor."""
    if not state['is_initialized']:
        return jsonify({'error': 'System not initialized'}), 503

    df = state['traffic_df']
    results = state['detection_results']

    limit = int(request.args.get('limit', 50))
    protocol_filter = request.args.get('protocol', None)
    anomaly_only = request.args.get('anomaly_only', 'false') == 'true'

    if df is None:
        return jsonify({'packets': [], 'total': 0})

    # Build response
    packets = []
    for i in range(min(limit, len(df))):
        row = df.iloc[i]
        is_anomaly = bool(results['is_anomalous'][i]) if results else False

        if anomaly_only and not is_anomaly:
            continue
        if protocol_filter and str(getattr(row, 'protocol', '')) != protocol_filter:
            continue

        packets.append({
            'id': f"PKT-{i:06d}",
            'timestamp': str(getattr(row, 'timestamp', '')),
            'src_ip': str(getattr(row, 'src_ip', '')),
            'dst_ip': str(getattr(row, 'dst_ip', '')),
            'protocol': str(getattr(row, 'protocol', '')),
            'packet_size': int(getattr(row, 'packet_size', 0)),
            'status': 'anomaly' if is_anomaly else 'normal',
            'flags': str(getattr(row, 'flags', '')),
        })

    return jsonify({
        'packets': packets,
        'total': len(df),
        'normal_count': int(np.sum(~results['is_anomalous'])) if results else 0,
        'anomaly_count': int(np.sum(results['is_anomalous'])) if results else 0,
    })


@app.route('/api/anomaly', methods=['GET'])
def get_anomaly_detection():
    """Get anomaly detection results."""
    if not state['is_initialized']:
        return jsonify({'error': 'System not initialized'}), 503

    results = state['detection_results']
    detector = state['detector']
    X = state['feature_matrix']
    features = state['feature_names']
    metrics = state['metrics'] or {}

    # Baseline comparison
    comparison = detector.baseline_model.get_comparison(X, features)
    baseline_data = comparison.to_dict('records') if not comparison.empty else []

    # Cluster info
    cluster_labels = results['cluster_results']['cluster_labels']
    cluster_sizes = {}
    for c in range(detector.n_clusters):
        cluster_sizes[f"Cluster {c}"] = int(np.sum(cluster_labels == c))

    return jsonify({
        'engine_status': 'active',
        'total_anomalies': results['total_anomalous'],
        'total_samples': results['total_samples'],
        'anomaly_rate': results['anomaly_rate'],
        'threshold_only': results['threshold_only'],
        'cluster_only': results['cluster_only'],
        'both_methods': results['both_methods'],
        'sigma_multiplier': detector.sigma_multiplier,
        'n_clusters': detector.n_clusters,
        'anomaly_cluster': detector.anomaly_cluster,
        'cluster_sizes': cluster_sizes,
        'baseline_comparison': baseline_data,
        'metrics': {
            'accuracy': metrics.get('accuracy', 0),
            'precision': metrics.get('precision', 0),
            'recall': metrics.get('recall', 0),
            'f1_score': metrics.get('f1_score', 0),
            'false_positive_rate': metrics.get('false_positive_rate', 0),
        },
    })


@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Get alert history with optional filters."""
    severity = request.args.get('severity', None)
    alert_type = request.args.get('type', None)
    limit = int(request.args.get('limit', 50))

    alerts = state['alert_manager'].get_alerts(
        severity=severity,
        alert_type=alert_type,
        limit=limit,
    )

    stats = state['alert_manager'].get_statistics()

    return jsonify({
        'alerts': alerts,
        'statistics': stats,
    })


@app.route('/api/alerts/<alert_id>/resolve', methods=['POST'])
def resolve_alert(alert_id):
    """Resolve an alert."""
    success = state['alert_manager'].resolve_alert(alert_id)
    return jsonify({'success': success, 'alert_id': alert_id})


@app.route('/api/settings', methods=['GET'])
def get_settings():
    """Get current settings."""
    return jsonify(state['settings'])


@app.route('/api/settings', methods=['POST'])
def update_settings():
    """Update settings."""
    data = request.json
    if data:
        state['settings'].update(data)
        logger.info(f"Settings updated: {data}")
    return jsonify({'success': True, 'settings': state['settings']})


@app.route('/api/metrics', methods=['GET'])
def get_metrics():
    """Get evaluation metrics."""
    metrics = state['metrics'] or {}
    return jsonify({
        'accuracy': metrics.get('accuracy', 0),
        'precision': metrics.get('precision', 0),
        'recall': metrics.get('recall', 0),
        'f1_score': metrics.get('f1_score', 0),
        'false_positive_rate': metrics.get('false_positive_rate', 0),
        'confusion_matrix': metrics.get('confusion_matrix', []),
        'true_positives': metrics.get('true_positives', 0),
        'false_positives': metrics.get('false_positives', 0),
        'true_negatives': metrics.get('true_negatives', 0),
        'false_negatives': metrics.get('false_negatives', 0),
    })


@app.route('/api/baseline', methods=['GET'])
def get_baseline():
    """Get baseline model details."""
    if not state['is_initialized'] or state['detector'] is None:
        return jsonify({'error': 'System not initialized'}), 503

    baseline = state['detector'].baseline_model
    thresholds = baseline.get_thresholds(state['settings']['sigma_multiplier'])

    return jsonify({
        'trained_at': baseline.trained_at,
        'training_samples': baseline.training_samples,
        'features': baseline.feature_names,
        'thresholds': thresholds,
        'baseline_stats': baseline.baseline,
    })


# =============================================================================
# Main
# =============================================================================
if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='Anomaly Traffic Monitor API Server')
    parser.add_argument('-p', '--port', type=int, default=5000, help='Server port')
    parser.add_argument('--host', default='0.0.0.0', help='Server host')
    parser.add_argument('--debug', action='store_true', help='Enable debug mode')

    args = parser.parse_args()

    # Initialize system in background thread
    init_thread = threading.Thread(target=initialize_system, daemon=True)
    init_thread.start()

    logger.info(f"Starting API server on {args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=args.debug)
