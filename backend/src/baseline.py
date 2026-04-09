"""
baseline.py — Baseline Modeling Module
========================================
Learns normal traffic behavior by computing statistical baselines
(mean, standard deviation) from training data. Saves baseline model
for comparison against incoming traffic.

Part of: Anomaly-Based Network Traffic Monitoring System
Course: BTP2CSE315 | IILM University | 2025-26
"""

import os
import json
import logging
import numpy as np
import pandas as pd
import joblib
from datetime import datetime

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE_DIR = os.path.join(BASE_DIR, 'data', 'baseline')


class BaselineModel:
    """
    Computes and stores baseline statistics for normal network traffic.
    Used for threshold-based anomaly detection.

    Baseline metrics per feature:
    - mean (μ): Average value during normal operation
    - std (σ): Standard deviation during normal operation
    - min/max: Range during normal operation
    - percentiles: 25th, 50th (median), 75th, 95th, 99th
    """

    def __init__(self):
        self.baseline = {}       # Feature name → statistics dict
        self.feature_names = []
        self.training_samples = 0
        self.trained_at = None
        self.is_fitted = False

    def fit(self, X, feature_names, labels=None):
        """
        Compute baseline statistics from normal traffic data.

        Args:
            X (np.ndarray): Feature matrix (n_samples, n_features).
            feature_names (list): Names of features.
            labels (np.ndarray): Optional labels. If provided, only uses 'normal' samples.

        Returns:
            dict: Computed baseline statistics.
        """
        # Filter to normal traffic only
        if labels is not None:
            normal_mask = labels == 'normal'
            X_normal = X[normal_mask]
            logger.info(f"Using {np.sum(normal_mask)}/{len(labels)} normal samples for baseline")
        else:
            X_normal = X
            logger.info(f"No labels provided. Using all {len(X)} samples for baseline")

        if len(X_normal) == 0:
            raise ValueError("No normal traffic samples found for baseline computation.")

        self.feature_names = list(feature_names)
        self.training_samples = len(X_normal)
        self.baseline = {}

        for i, name in enumerate(feature_names):
            values = X_normal[:, i]
            self.baseline[name] = {
                'mean': float(np.mean(values)),
                'std': float(np.std(values)),
                'min': float(np.min(values)),
                'max': float(np.max(values)),
                'median': float(np.median(values)),
                'p25': float(np.percentile(values, 25)),
                'p75': float(np.percentile(values, 75)),
                'p95': float(np.percentile(values, 95)),
                'p99': float(np.percentile(values, 99)),
            }

        self.trained_at = datetime.now().isoformat()
        self.is_fitted = True

        logger.info(f"Baseline computed for {len(self.baseline)} features "
                     f"from {self.training_samples} normal samples")

        return self.baseline

    def check_deviation(self, X, feature_names=None, sigma_multiplier=2.0):
        """
        Check how much each sample deviates from the baseline.

        Args:
            X (np.ndarray): Feature matrix to check.
            feature_names (list): Feature names (must match baseline).
            sigma_multiplier (float): Number of standard deviations for anomaly threshold.

        Returns:
            dict: Per-feature deviation results.
                - deviations: Distance from mean in units of σ
                - is_anomalous: Boolean flags per feature per sample
                - anomaly_scores: Overall anomaly score per sample
        """
        if not self.is_fitted:
            raise RuntimeError("Baseline not fitted. Call fit() first.")

        if feature_names is None:
            feature_names = self.feature_names

        n_samples = X.shape[0]
        n_features = X.shape[1]

        deviations = np.zeros((n_samples, n_features))
        is_anomalous = np.zeros((n_samples, n_features), dtype=bool)

        for i, name in enumerate(feature_names):
            if name not in self.baseline:
                continue

            stats = self.baseline[name]
            mean = stats['mean']
            std = stats['std']

            if std > 0:
                # Z-score: how many σ away from mean
                deviations[:, i] = np.abs(X[:, i] - mean) / std
            else:
                # If std is 0, any deviation from mean is anomalous
                deviations[:, i] = np.abs(X[:, i] - mean)

            is_anomalous[:, i] = deviations[:, i] > sigma_multiplier

        # Overall anomaly score: mean deviation across features
        anomaly_scores = np.mean(deviations, axis=1)

        # A sample is anomalous if any feature exceeds threshold
        sample_anomalous = np.any(is_anomalous, axis=1)

        feature_anomaly_counts = {
            name: int(np.sum(is_anomalous[:, i]))
            for i, name in enumerate(feature_names)
            if name in self.baseline
        }

        results = {
            'deviations': deviations,
            'is_anomalous': is_anomalous,
            'anomaly_scores': anomaly_scores,
            'sample_anomalous': sample_anomalous,
            'total_anomalous': int(np.sum(sample_anomalous)),
            'total_samples': n_samples,
            'anomaly_rate': float(np.mean(sample_anomalous)),
            'feature_anomaly_counts': feature_anomaly_counts,
            'sigma_multiplier': sigma_multiplier,
        }

        logger.info(f"Deviation check: {results['total_anomalous']}/{n_samples} "
                     f"anomalous ({results['anomaly_rate']:.2%}) at {sigma_multiplier}σ")

        return results

    def get_comparison(self, X, feature_names=None):
        """
        Get a comparison table: baseline vs current traffic statistics.

        Args:
            X (np.ndarray): Current traffic feature matrix.
            feature_names (list): Feature names.

        Returns:
            pd.DataFrame: Comparison table.
        """
        if not self.is_fitted:
            raise RuntimeError("Baseline not fitted.")

        if feature_names is None:
            feature_names = self.feature_names

        rows = []
        for i, name in enumerate(feature_names):
            if name not in self.baseline:
                continue

            stats = self.baseline[name]
            current_values = X[:, i]

            deviation = abs(float(np.mean(current_values)) - stats['mean'])
            is_anomalous = deviation > 2 * stats['std'] if stats['std'] > 0 else deviation > 0

            rows.append({
                'feature': name,
                'baseline_mean': round(stats['mean'], 4),
                'baseline_std': round(stats['std'], 4),
                'current_mean': round(float(np.mean(current_values)), 4),
                'current_std': round(float(np.std(current_values)), 4),
                'deviation': round(deviation, 4),
                'status': 'ANOMALOUS' if is_anomalous else 'NORMAL',
            })

        return pd.DataFrame(rows)

    def save(self, filepath=None):
        """
        Save baseline model to disk.

        Args:
            filepath (str): Output path. Auto-generated if None.

        Returns:
            str: Path to saved model.
        """
        if not self.is_fitted:
            raise RuntimeError("Cannot save unfitted baseline.")

        if filepath is None:
            filepath = os.path.join(BASELINE_DIR, 'baseline_model.json')

        os.makedirs(os.path.dirname(filepath), exist_ok=True)

        model_data = {
            'baseline': self.baseline,
            'feature_names': self.feature_names,
            'training_samples': self.training_samples,
            'trained_at': self.trained_at,
        }

        with open(filepath, 'w') as f:
            json.dump(model_data, f, indent=2)

        logger.info(f"Baseline model saved → {filepath}")
        return filepath

    def load(self, filepath=None):
        """
        Load baseline model from disk.

        Args:
            filepath (str): Path to model file.

        Returns:
            dict: Loaded baseline.
        """
        if filepath is None:
            filepath = os.path.join(BASELINE_DIR, 'baseline_model.json')

        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Baseline model not found: {filepath}")

        with open(filepath, 'r') as f:
            model_data = json.load(f)

        self.baseline = model_data['baseline']
        self.feature_names = model_data['feature_names']
        self.training_samples = model_data['training_samples']
        self.trained_at = model_data.get('trained_at')
        self.is_fitted = True

        logger.info(f"Baseline model loaded from {filepath} "
                     f"({self.training_samples} training samples, "
                     f"{len(self.feature_names)} features)")

        return self.baseline

    def get_thresholds(self, sigma_multiplier=2.0):
        """
        Get upper and lower anomaly thresholds for each feature.

        Args:
            sigma_multiplier (float): Number of σ for threshold.

        Returns:
            dict: Feature name → {lower, upper} thresholds.
        """
        if not self.is_fitted:
            raise RuntimeError("Baseline not fitted.")

        thresholds = {}
        for name, stats in self.baseline.items():
            thresholds[name] = {
                'lower': stats['mean'] - sigma_multiplier * stats['std'],
                'upper': stats['mean'] + sigma_multiplier * stats['std'],
                'mean': stats['mean'],
                'std': stats['std'],
            }

        return thresholds

    def summary(self):
        """Print baseline summary."""
        if not self.is_fitted:
            print("Baseline not fitted.")
            return

        print(f"\n{'='*60}")
        print(f"  BASELINE MODEL SUMMARY")
        print(f"{'='*60}")
        print(f"  Trained at:        {self.trained_at}")
        print(f"  Training samples:  {self.training_samples}")
        print(f"  Features:          {len(self.feature_names)}")
        print(f"{'='*60}")

        for name in self.feature_names:
            if name in self.baseline:
                s = self.baseline[name]
                print(f"\n  {name}:")
                print(f"    Mean: {s['mean']:.4f}  |  Std: {s['std']:.4f}")
                print(f"    Range: [{s['min']:.4f}, {s['max']:.4f}]")
                print(f"    Percentiles: 25th={s['p25']:.4f}, 50th={s['median']:.4f}, "
                      f"75th={s['p75']:.4f}, 95th={s['p95']:.4f}")

        print(f"\n{'='*60}\n")


# =============================================================================
# CLI Entry Point
# =============================================================================
if __name__ == '__main__':
    import argparse
    from preprocess import preprocess_pipeline

    parser = argparse.ArgumentParser(description='Baseline Modeling Module')
    parser.add_argument('input', help='Input CSV file (raw or processed traffic data)')
    parser.add_argument('-o', '--output', help='Output baseline model path')
    parser.add_argument('-s', '--sigma', type=float, default=2.0, help='Sigma multiplier for thresholds')
    parser.add_argument('--summary', action='store_true', help='Print baseline summary')

    args = parser.parse_args()

    # Run preprocessing pipeline
    preprocessor, X, features, labels = preprocess_pipeline(args.input)

    # Fit baseline
    baseline = BaselineModel()
    baseline.fit(X, features, labels)

    # Save
    baseline.save(args.output)

    if args.summary:
        baseline.summary()

    # Show thresholds
    thresholds = baseline.get_thresholds(args.sigma)
    print(f"\nThresholds at {args.sigma}σ:")
    for name, t in thresholds.items():
        print(f"  {name}: [{t['lower']:.4f}, {t['upper']:.4f}]")
