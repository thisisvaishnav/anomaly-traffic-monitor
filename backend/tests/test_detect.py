"""
test_detect.py — Unit Tests for Anomaly Detection System
=========================================================
Tests for preprocessing, baseline modeling, anomaly detection,
and alert generation modules.

Run: python -m pytest tests/test_detect.py -v
Or:  python tests/test_detect.py

Part of: Anomaly-Based Network Traffic Monitoring System
Course: BTP2CSE315 | IILM University | 2025-26
"""

import os
import sys
import unittest
import numpy as np
import pandas as pd
import tempfile
import shutil

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src'))

from capture import generate_sample_data
from preprocess import DataPreprocessor, preprocess_pipeline
from baseline import BaselineModel
from detect import AnomalyDetector
from alerts import AlertManager, Alert, AlertSeverity


class TestSampleDataGeneration(unittest.TestCase):
    """Test the sample data generator."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir)

    def test_generate_sample_data(self):
        """Test sample data generation with correct shape and labels."""
        output_path = os.path.join(self.temp_dir, 'test_data.csv')
        df = generate_sample_data(num_records=1000, attack_ratio=0.2, output_path=output_path)

        self.assertEqual(len(df), 1000)
        self.assertTrue(os.path.exists(output_path))
        self.assertIn('label', df.columns)
        self.assertIn('src_ip', df.columns)
        self.assertIn('dst_ip', df.columns)
        self.assertIn('protocol', df.columns)
        self.assertIn('packet_size', df.columns)

    def test_label_distribution(self):
        """Test that attack ratio is approximately correct."""
        df = generate_sample_data(num_records=1000, attack_ratio=0.2,
                                   output_path=os.path.join(self.temp_dir, 'test.csv'))

        attack_count = (df['label'] == 'attack').sum()
        normal_count = (df['label'] == 'normal').sum()

        self.assertEqual(attack_count, 200)  # 20% of 1000
        self.assertEqual(normal_count, 800)
        self.assertEqual(attack_count + normal_count, 1000)

    def test_attack_types(self):
        """Test that various attack types are generated."""
        df = generate_sample_data(num_records=2000, attack_ratio=0.3,
                                   output_path=os.path.join(self.temp_dir, 'test.csv'))

        attack_df = df[df['label'] == 'attack']
        attack_types = attack_df['attack_type'].unique()

        self.assertGreater(len(attack_types), 0)
        # Should have at least some attack types
        expected_types = {'DoS', 'DDoS', 'Port Scan', 'Brute Force', 'SYN Flood', 'DNS Amplification'}
        self.assertTrue(len(set(attack_types) & expected_types) > 0)


class TestPreprocessing(unittest.TestCase):
    """Test data preprocessing module."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.data_path = os.path.join(self.temp_dir, 'test_data.csv')
        generate_sample_data(num_records=500, attack_ratio=0.15, output_path=self.data_path)

    def tearDown(self):
        shutil.rmtree(self.temp_dir)

    def test_load_data(self):
        """Test data loading."""
        preprocessor = DataPreprocessor()
        df = preprocessor.load_data(self.data_path)

        self.assertIsInstance(df, pd.DataFrame)
        self.assertEqual(len(df), 500)

    def test_clean_data(self):
        """Test data cleaning removes no valid rows from clean data."""
        preprocessor = DataPreprocessor()
        preprocessor.load_data(self.data_path)
        cleaned = preprocessor.clean_data()

        self.assertLessEqual(len(cleaned), 500)
        self.assertGreater(len(cleaned), 0)

    def test_feature_extraction(self):
        """Test feature extraction produces expected columns."""
        preprocessor = DataPreprocessor()
        preprocessor.load_data(self.data_path)
        preprocessor.clean_data()
        features_df = preprocessor.extract_flow_features()

        self.assertIn('is_syn', features_df.columns)
        # Should have protocol one-hot columns
        proto_cols = [c for c in features_df.columns if c.startswith('proto_')]
        self.assertGreater(len(proto_cols), 0)

    def test_feature_matrix(self):
        """Test feature matrix generation."""
        preprocessor = DataPreprocessor()
        preprocessor.load_data(self.data_path)
        preprocessor.clean_data()
        preprocessor.extract_flow_features()
        X, feature_names, labels = preprocessor.get_feature_matrix()

        self.assertEqual(X.shape[0], len(preprocessor.feature_df))
        self.assertEqual(X.shape[1], len(feature_names))
        self.assertIsNotNone(labels)
        self.assertFalse(np.isnan(X).any())

    def test_normalization(self):
        """Test min-max normalization to [0, 1]."""
        preprocessor = DataPreprocessor()
        preprocessor.load_data(self.data_path)
        preprocessor.clean_data()
        preprocessor.extract_flow_features()
        X, _, _ = preprocessor.get_feature_matrix()
        X_norm = preprocessor.normalize_features(X)

        self.assertTrue(np.all(X_norm >= 0))
        self.assertTrue(np.all(X_norm <= 1))

    def test_preprocess_pipeline(self):
        """Test the full preprocessing pipeline."""
        preprocessor, X, features, labels = preprocess_pipeline(self.data_path)

        self.assertIsNotNone(preprocessor)
        self.assertIsNotNone(X)
        self.assertGreater(len(features), 0)
        self.assertIsNotNone(labels)


class TestBaselineModel(unittest.TestCase):
    """Test baseline modeling module."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        data_path = os.path.join(self.temp_dir, 'test_data.csv')
        generate_sample_data(num_records=500, attack_ratio=0.15, output_path=data_path)

        self.preprocessor, self.X, self.features, self.labels = preprocess_pipeline(data_path)

    def tearDown(self):
        shutil.rmtree(self.temp_dir)

    def test_fit_baseline(self):
        """Test baseline fitting with normal data."""
        model = BaselineModel()
        baseline = model.fit(self.X, self.features, self.labels)

        self.assertTrue(model.is_fitted)
        self.assertEqual(len(baseline), len(self.features))

        for name in self.features:
            if name in baseline:
                self.assertIn('mean', baseline[name])
                self.assertIn('std', baseline[name])
                self.assertGreaterEqual(baseline[name]['std'], 0)

    def test_deviation_check(self):
        """Test deviation check returns valid results."""
        model = BaselineModel()
        model.fit(self.X, self.features, self.labels)

        results = model.check_deviation(self.X, self.features, sigma_multiplier=2.0)

        self.assertIn('deviations', results)
        self.assertIn('anomaly_scores', results)
        self.assertIn('sample_anomalous', results)
        self.assertEqual(len(results['anomaly_scores']), len(self.X))

    def test_save_load(self):
        """Test model persistence."""
        model = BaselineModel()
        model.fit(self.X, self.features, self.labels)

        filepath = os.path.join(self.temp_dir, 'baseline.json')
        model.save(filepath)
        self.assertTrue(os.path.exists(filepath))

        # Load into new model
        model2 = BaselineModel()
        model2.load(filepath)

        self.assertTrue(model2.is_fitted)
        self.assertEqual(model.training_samples, model2.training_samples)
        self.assertEqual(len(model.baseline), len(model2.baseline))

    def test_thresholds(self):
        """Test threshold computation."""
        model = BaselineModel()
        model.fit(self.X, self.features, self.labels)

        thresholds = model.get_thresholds(sigma_multiplier=2.0)

        for name in self.features:
            if name in thresholds:
                self.assertIn('lower', thresholds[name])
                self.assertIn('upper', thresholds[name])
                self.assertLessEqual(thresholds[name]['lower'], thresholds[name]['upper'])


class TestAnomalyDetector(unittest.TestCase):
    """Test the anomaly detection engine."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        data_path = os.path.join(self.temp_dir, 'test_data.csv')
        generate_sample_data(num_records=500, attack_ratio=0.15, output_path=data_path)

        self.preprocessor, self.X, self.features, self.labels = preprocess_pipeline(data_path)

    def tearDown(self):
        shutil.rmtree(self.temp_dir)

    def test_train(self):
        """Test detector training."""
        detector = AnomalyDetector(sigma_multiplier=2.0, n_clusters=4)
        detector.train(self.X, self.features, self.labels)

        self.assertTrue(detector.is_trained)
        self.assertIsNotNone(detector.kmeans_model)
        self.assertIsNotNone(detector.anomaly_cluster)

    def test_threshold_detection(self):
        """Test threshold-based detection."""
        detector = AnomalyDetector(sigma_multiplier=2.0)
        detector.train(self.X, self.features, self.labels)

        results = detector.detect_threshold(self.X, self.features)

        self.assertIn('sample_anomalous', results)
        self.assertIn('total_anomalous', results)
        self.assertEqual(len(results['sample_anomalous']), len(self.X))

    def test_clustering_detection(self):
        """Test K-Means clustering detection."""
        detector = AnomalyDetector(n_clusters=4)
        detector.train(self.X, self.features, self.labels)

        results = detector.detect_clustering(self.X)

        self.assertIn('cluster_labels', results)
        self.assertIn('is_anomalous', results)
        self.assertEqual(len(results['cluster_labels']), len(self.X))

    def test_combined_detection(self):
        """Test combined detection (both methods)."""
        detector = AnomalyDetector(sigma_multiplier=2.0, n_clusters=4)
        detector.train(self.X, self.features, self.labels)

        results = detector.detect(self.X, self.features)

        self.assertIn('predictions', results)
        self.assertIn('anomaly_scores', results)
        self.assertEqual(len(results['predictions']), len(self.X))

        # Predictions should be 'normal' or 'attack'
        unique_preds = set(results['predictions'])
        self.assertTrue(unique_preds.issubset({'normal', 'attack'}))

    def test_evaluation(self):
        """Test performance evaluation."""
        detector = AnomalyDetector(sigma_multiplier=2.0, n_clusters=4)
        detector.train(self.X, self.features, self.labels)

        results = detector.detect(self.X, self.features)
        metrics = detector.evaluate(results['predictions'], self.labels)

        self.assertIn('accuracy', metrics)
        self.assertIn('precision', metrics)
        self.assertIn('recall', metrics)
        self.assertIn('f1_score', metrics)
        self.assertIn('false_positive_rate', metrics)

        # Metrics should be between 0 and 1
        self.assertGreaterEqual(metrics['accuracy'], 0)
        self.assertLessEqual(metrics['accuracy'], 1)
        self.assertGreaterEqual(metrics['f1_score'], 0)

    def test_model_persistence(self):
        """Test saving and loading detector models."""
        detector = AnomalyDetector(sigma_multiplier=2.0, n_clusters=4)
        detector.train(self.X, self.features, self.labels)

        save_dir = os.path.join(self.temp_dir, 'models')
        detector.save_model(save_dir)

        # Load into new detector
        detector2 = AnomalyDetector()
        detector2.load_model(save_dir)

        self.assertTrue(detector2.is_trained)
        self.assertEqual(detector.anomaly_cluster, detector2.anomaly_cluster)


class TestAlertManager(unittest.TestCase):
    """Test the alert management module."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.manager = AlertManager(
            cooldown_seconds=0,  # Disable cooldown for testing
            log_to_console=False,
        )
        # Override log path
        self.manager.log_filepath = os.path.join(self.temp_dir, 'test_alerts.csv')
        self.manager._init_log_file()

    def tearDown(self):
        shutil.rmtree(self.temp_dir)

    def test_generate_alert(self):
        """Test alert generation."""
        alert = self.manager.generate_alert(
            alert_type='DoS',
            source_ip='45.33.32.156',
            target_ip='10.0.0.5',
            protocol='TCP',
            anomaly_score=0.85,
            packet_count=5000,
        )

        self.assertIsNotNone(alert)
        self.assertEqual(alert.alert_type, 'DoS')
        self.assertEqual(alert.severity, AlertSeverity.CRITICAL)  # Score 0.85 > 0.8 = CRITICAL
        self.assertFalse(alert.resolved)

    def test_severity_auto_determination(self):
        """Test automatic severity assignment."""
        # Critical: score > 0.8 and DDoS
        alert1 = self.manager.generate_alert('DDoS', '1.2.3.4', anomaly_score=0.95)
        self.assertEqual(alert1.severity, AlertSeverity.CRITICAL)

        # Info: low score
        alert2 = self.manager.generate_alert('Port Scan', '5.6.7.8', anomaly_score=0.3)
        self.assertEqual(alert2.severity, AlertSeverity.INFO)

    def test_alert_filtering(self):
        """Test alert filtering by severity."""
        self.manager.generate_alert('DoS', '1.1.1.1', severity=AlertSeverity.CRITICAL, anomaly_score=0.9)
        self.manager.generate_alert('Port Scan', '2.2.2.2', severity=AlertSeverity.INFO, anomaly_score=0.3)
        self.manager.generate_alert('DDoS', '3.3.3.3', severity=AlertSeverity.CRITICAL, anomaly_score=0.95)

        critical_alerts = self.manager.get_alerts(severity=AlertSeverity.CRITICAL)
        self.assertEqual(len(critical_alerts), 2)

        info_alerts = self.manager.get_alerts(severity=AlertSeverity.INFO)
        self.assertEqual(len(info_alerts), 1)

    def test_cooldown(self):
        """Test alert cooldown prevents duplicate alerts."""
        manager = AlertManager(cooldown_seconds=300, log_to_console=False)
        manager.log_filepath = os.path.join(self.temp_dir, 'cooldown_test.csv')
        manager._init_log_file()

        alert1 = manager.generate_alert('DoS', '1.1.1.1', anomaly_score=0.85)
        alert2 = manager.generate_alert('DoS', '1.1.1.1', anomaly_score=0.85)  # Same IP + type

        self.assertIsNotNone(alert1)
        self.assertIsNone(alert2)  # Should be suppressed by cooldown

    def test_resolve_alert(self):
        """Test alert resolution."""
        alert = self.manager.generate_alert('DoS', '1.1.1.1', anomaly_score=0.85)
        success = self.manager.resolve_alert(alert.id)

        self.assertTrue(success)
        self.assertTrue(alert.resolved)
        self.assertIsNotNone(alert.resolved_at)

    def test_statistics(self):
        """Test alert statistics."""
        self.manager.generate_alert('DoS', '1.1.1.1', severity=AlertSeverity.CRITICAL, anomaly_score=0.9)
        self.manager.generate_alert('Port Scan', '2.2.2.2', severity=AlertSeverity.INFO, anomaly_score=0.3)

        stats = self.manager.get_statistics()

        self.assertEqual(stats['total_alerts'], 2)
        self.assertEqual(stats['severity_counts'][AlertSeverity.CRITICAL], 1)
        self.assertEqual(stats['severity_counts'][AlertSeverity.INFO], 1)

    def test_file_logging(self):
        """Test that alerts are written to CSV file."""
        self.manager.generate_alert('DoS', '1.1.1.1', anomaly_score=0.85)

        self.assertTrue(os.path.exists(self.manager.log_filepath))
        df = pd.read_csv(self.manager.log_filepath)
        self.assertGreater(len(df), 0)

    def test_json_export(self):
        """Test JSON export."""
        self.manager.generate_alert('DoS', '1.1.1.1', anomaly_score=0.85)

        export_path = os.path.join(self.temp_dir, 'export.json')
        self.manager.export_json(export_path)

        self.assertTrue(os.path.exists(export_path))


# =============================================================================
# Run all tests
# =============================================================================
if __name__ == '__main__':
    unittest.main(verbosity=2)
