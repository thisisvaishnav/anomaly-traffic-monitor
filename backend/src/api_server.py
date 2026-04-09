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

from capture import generate_sample_data
from preprocess import DataPreprocessor, preprocess_pipeline
from baseline import BaselineModel
from detect import AnomalyDetector
from alerts import AlertManager, AlertSeverity

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, 'data')
PROCESSED_DIR = os.path.join(DATA_DIR, 'processed')
BASELINE_DIR = os.path.join(DATA_DIR, 'baseline')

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
    }
}


def initialize_system():
    """Initialize the detection system with sample data."""
    logger.info("Initializing anomaly detection system...")

    try:
        # Step 1: Generate sample data if not exists
        sample_path = os.path.join(PROCESSED_DIR, 'sample_traffic.csv')
        if not os.path.exists(sample_path):
            logger.info("Generating sample traffic data...")
            generate_sample_data(num_records=5000, attack_ratio=0.15, output_path=sample_path)

        # Step 2: Preprocess
        logger.info("Preprocessing data...")
        preprocessor, X, features, labels = preprocess_pipeline(sample_path)
        state['preprocessor'] = preprocessor
        state['feature_matrix'] = X
        state['feature_names'] = features
        state['labels'] = labels
        state['traffic_df'] = preprocessor.feature_df

        # Step 3: Train detector
        logger.info("Training anomaly detector...")
        detector = AnomalyDetector(
            sigma_multiplier=state['settings']['sigma_multiplier'],
            n_clusters=state['settings']['n_clusters'],
        )

        # Split for training
        np.random.seed(42)
        n = len(X)
        indices = np.random.permutation(n)
        split = int(0.7 * n)
        X_train = X[indices[:split]]
        labels_train = labels[indices[:split]] if labels is not None else None

        detector.train(X_train, features, labels_train)
        state['detector'] = detector

        # Step 4: Run detection on full dataset
        logger.info("Running initial detection...")
        results = detector.detect(X, features)
        state['detection_results'] = results

        # Step 5: Evaluate
        if labels is not None:
            metrics = detector.evaluate(results['predictions'], labels)
            state['metrics'] = metrics

        # Step 6: Generate initial alerts
        alert_df = state['traffic_df']
        if alert_df is not None and len(alert_df) > 0:
            # Generate alerts for first batch of anomalies
            anomaly_indices = np.where(results['is_anomalous'])[0][:50]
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

        # Save models
        detector.save_model()

        state['is_initialized'] = True
        logger.info("✅ System initialized successfully!")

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
