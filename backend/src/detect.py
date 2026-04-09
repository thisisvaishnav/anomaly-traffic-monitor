"""
detect.py — Anomaly Detection Engine
======================================
Implements two detection methods:
1. Threshold-based detection using baseline statistics (μ ± Nσ)
2. K-Means clustering to identify outlier traffic patterns

Part of: Anomaly-Based Network Traffic Monitoring System
Course: BTP2CSE315 | IILM University | 2025-26
"""

import os
import logging
import numpy as np
import pandas as pd
import joblib
from datetime import datetime
from sklearn.cluster import KMeans
from sklearn.metrics import (
    silhouette_score,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

from baseline import BaselineModel

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE_DIR = os.path.join(BASE_DIR, 'data', 'baseline')


class AnomalyDetector:
    """
    Anomaly detection engine combining:
    1. Threshold-based detection (statistical baseline)
    2. K-Means clustering (unsupervised pattern detection)
    """

    def __init__(self, sigma_multiplier=2.0, n_clusters=4):
        """
        Args:
            sigma_multiplier (float): Threshold = μ ± (σ × multiplier). Default: 2.0
            n_clusters (int): Number of K-Means clusters. Default: 4
        """
        self.sigma_multiplier = sigma_multiplier
        self.n_clusters = n_clusters

        # Models
        self.baseline_model = BaselineModel()
        self.kmeans_model = None
        self.anomaly_cluster = None  # Index of the cluster identified as anomalous

        # Results
        self.threshold_results = None
        self.cluster_results = None
        self.combined_results = None
        self.is_trained = False

    def train(self, X, feature_names, labels=None):
        """
        Train both detection models on the training data.

        Args:
            X (np.ndarray): Feature matrix (n_samples, n_features).
            feature_names (list): Feature names.
            labels (np.ndarray): Optional ground truth labels ('normal'/'attack').
        """
        logger.info("="*50)
        logger.info("TRAINING ANOMALY DETECTION ENGINE")
        logger.info("="*50)

        # 1. Train baseline model
        logger.info("\n--- Step 1: Fitting Baseline Model ---")
        self.baseline_model.fit(X, feature_names, labels)

        # 2. Train K-Means clustering
        logger.info("\n--- Step 2: Training K-Means Clustering ---")
        self._train_kmeans(X, labels)

        self.is_trained = True
        logger.info("\nTraining complete ✓")

    def _train_kmeans(self, X, labels=None):
        """Train K-Means clustering model."""
        self.kmeans_model = KMeans(
            n_clusters=self.n_clusters,
            random_state=42,
            n_init=10,
            max_iter=300,
        )

        cluster_labels = self.kmeans_model.fit_predict(X)

        # Compute silhouette score
        if len(set(cluster_labels)) > 1:
            sil_score = silhouette_score(X, cluster_labels, sample_size=min(5000, len(X)))
            logger.info(f"K-Means silhouette score: {sil_score:.4f}")

        # Identify the anomaly cluster
        # If labels are available, the cluster with the highest attack ratio is anomalous
        if labels is not None:
            attack_ratios = {}
            for c in range(self.n_clusters):
                mask = cluster_labels == c
                if np.sum(mask) > 0:
                    attack_count = np.sum(labels[mask] == 'attack')
                    attack_ratios[c] = attack_count / np.sum(mask)
                else:
                    attack_ratios[c] = 0

            self.anomaly_cluster = max(attack_ratios, key=attack_ratios.get)
            logger.info(f"Cluster attack ratios: {attack_ratios}")
            logger.info(f"Anomaly cluster identified: {self.anomaly_cluster} "
                         f"(attack ratio: {attack_ratios[self.anomaly_cluster]:.2%})")
        else:
            # Without labels, use the cluster farthest from all centroids
            centroids = self.kmeans_model.cluster_centers_
            overall_centroid = np.mean(centroids, axis=0)
            distances = np.linalg.norm(centroids - overall_centroid, axis=1)
            self.anomaly_cluster = int(np.argmax(distances))
            logger.info(f"Anomaly cluster (farthest from center): {self.anomaly_cluster}")

        # Print cluster sizes
        for c in range(self.n_clusters):
            size = np.sum(cluster_labels == c)
            marker = " ← ANOMALY" if c == self.anomaly_cluster else ""
            logger.info(f"  Cluster {c}: {size} samples{marker}")

    def detect_threshold(self, X, feature_names=None):
        """
        Detect anomalies using threshold-based method (μ ± Nσ).

        Args:
            X (np.ndarray): Feature matrix to check.
            feature_names (list): Feature names.

        Returns:
            dict: Detection results with per-sample anomaly flags.
        """
        if not self.is_trained:
            raise RuntimeError("Detector not trained. Call train() first.")

        results = self.baseline_model.check_deviation(
            X, feature_names, self.sigma_multiplier
        )

        self.threshold_results = results
        logger.info(f"Threshold detection: {results['total_anomalous']}/{results['total_samples']} "
                     f"anomalous ({results['anomaly_rate']:.2%})")

        return results

    def detect_clustering(self, X):
        """
        Detect anomalies using K-Means clustering.
        Samples in the anomaly cluster are flagged.

        Args:
            X (np.ndarray): Feature matrix to check.

        Returns:
            dict: Detection results.
        """
        if not self.is_trained or self.kmeans_model is None:
            raise RuntimeError("Detector not trained.")

        cluster_labels = self.kmeans_model.predict(X)
        is_anomalous = cluster_labels == self.anomaly_cluster

        # Also compute distance to nearest centroid as anomaly score
        distances = self.kmeans_model.transform(X)  # Distance to each centroid
        min_distances = np.min(distances, axis=1)

        results = {
            'cluster_labels': cluster_labels,
            'is_anomalous': is_anomalous,
            'total_anomalous': int(np.sum(is_anomalous)),
            'total_samples': len(X),
            'anomaly_rate': float(np.mean(is_anomalous)),
            'centroid_distances': min_distances,
            'anomaly_cluster': self.anomaly_cluster,
        }

        self.cluster_results = results
        logger.info(f"Clustering detection: {results['total_anomalous']}/{results['total_samples']} "
                     f"anomalous ({results['anomaly_rate']:.2%})")

        return results

    def detect(self, X, feature_names=None):
        """
        Run combined detection using both methods.
        Uses a weighted anomaly score: samples above 0.5 combined score are flagged.

        Args:
            X (np.ndarray): Feature matrix.
            feature_names (list): Feature names.

        Returns:
            dict: Combined detection results.
        """
        logger.info("\n--- Running Combined Anomaly Detection ---")

        # Run both detectors
        threshold_res = self.detect_threshold(X, feature_names)
        cluster_res = self.detect_clustering(X)

        threshold_flags = threshold_res['sample_anomalous']
        cluster_flags = cluster_res['is_anomalous']

        # Compute combined anomaly score
        threshold_scores = threshold_res['anomaly_scores']
        cluster_scores = cluster_res['centroid_distances']

        # Normalize both to [0, 1]
        t_max = threshold_scores.max() if threshold_scores.max() > 0 else 1
        c_max = cluster_scores.max() if cluster_scores.max() > 0 else 1

        combined_scores = 0.5 * (threshold_scores / t_max) + 0.5 * (cluster_scores / c_max)

        # Use score-based thresholding for combined decision
        # Flagged if: (a) both methods agree, OR (b) combined score is high (> 0.5)
        both_flags = threshold_flags & cluster_flags
        combined_flags = both_flags | (combined_scores > 0.5)

        results = {
            'predictions': np.where(combined_flags, 'attack', 'normal'),
            'is_anomalous': combined_flags,
            'anomaly_scores': combined_scores,
            'total_anomalous': int(np.sum(combined_flags)),
            'total_samples': len(X),
            'anomaly_rate': float(np.mean(combined_flags)),
            'threshold_only': int(np.sum(threshold_flags & ~cluster_flags)),
            'cluster_only': int(np.sum(cluster_flags & ~threshold_flags)),
            'both_methods': int(np.sum(both_flags)),
            'threshold_results': threshold_res,
            'cluster_results': cluster_res,
        }

        self.combined_results = results

        logger.info(f"\nCombined Results:")
        logger.info(f"  Total anomalous: {results['total_anomalous']}/{results['total_samples']} "
                     f"({results['anomaly_rate']:.2%})")
        logger.info(f"  Threshold only: {results['threshold_only']}")
        logger.info(f"  Clustering only: {results['cluster_only']}")
        logger.info(f"  Both methods:   {results['both_methods']}")

        return results

    def evaluate(self, predictions, ground_truth):
        """
        Evaluate detection performance against ground truth labels.

        Args:
            predictions (np.ndarray): Predicted labels ('normal'/'attack').
            ground_truth (np.ndarray): Actual labels.

        Returns:
            dict: Evaluation metrics.
        """
        # Convert to binary: attack=1, normal=0
        y_true = (ground_truth == 'attack').astype(int)
        y_pred = (predictions == 'attack').astype(int)

        metrics = {
            'accuracy': float(accuracy_score(y_true, y_pred)),
            'precision': float(precision_score(y_true, y_pred, zero_division=0)),
            'recall': float(recall_score(y_true, y_pred, zero_division=0)),
            'f1_score': float(f1_score(y_true, y_pred, zero_division=0)),
            'confusion_matrix': confusion_matrix(y_true, y_pred).tolist(),
            'classification_report': classification_report(y_true, y_pred,
                                                           target_names=['Normal', 'Attack']),
        }

        # False positive rate
        tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
        metrics['true_positive_rate'] = float(tp / (tp + fn)) if (tp + fn) > 0 else 0
        metrics['false_positive_rate'] = float(fp / (fp + tn)) if (fp + tn) > 0 else 0
        metrics['true_negatives'] = int(tn)
        metrics['false_positives'] = int(fp)
        metrics['false_negatives'] = int(fn)
        metrics['true_positives'] = int(tp)

        logger.info(f"\n{'='*50}")
        logger.info(f"  EVALUATION RESULTS")
        logger.info(f"{'='*50}")
        logger.info(f"  Accuracy:            {metrics['accuracy']:.4f}")
        logger.info(f"  Precision:           {metrics['precision']:.4f}")
        logger.info(f"  Recall:              {metrics['recall']:.4f}")
        logger.info(f"  F1-Score:            {metrics['f1_score']:.4f}")
        logger.info(f"  False Positive Rate: {metrics['false_positive_rate']:.4f}")
        logger.info(f"  Confusion Matrix:")
        logger.info(f"    TN={tn}  FP={fp}")
        logger.info(f"    FN={fn}  TP={tp}")
        logger.info(f"\n{metrics['classification_report']}")
        logger.info(f"{'='*50}")

        return metrics

    def save_model(self, filepath=None):
        """
        Save the trained detection models to disk.

        Args:
            filepath (str): Output directory. Defaults to data/baseline/.
        """
        if not self.is_trained:
            raise RuntimeError("Cannot save untrained detector.")

        save_dir = filepath or BASELINE_DIR
        os.makedirs(save_dir, exist_ok=True)

        # Save baseline model
        self.baseline_model.save(os.path.join(save_dir, 'baseline_model.json'))

        # Save K-Means model
        kmeans_path = os.path.join(save_dir, 'kmeans_model.pkl')
        joblib.dump({
            'model': self.kmeans_model,
            'anomaly_cluster': self.anomaly_cluster,
            'n_clusters': self.n_clusters,
            'sigma_multiplier': self.sigma_multiplier,
        }, kmeans_path)

        logger.info(f"Detection models saved → {save_dir}")

    def load_model(self, filepath=None):
        """
        Load trained models from disk.

        Args:
            filepath (str): Directory containing model files.
        """
        load_dir = filepath or BASELINE_DIR

        # Load baseline
        baseline_path = os.path.join(load_dir, 'baseline_model.json')
        self.baseline_model.load(baseline_path)

        # Load K-Means
        kmeans_path = os.path.join(load_dir, 'kmeans_model.pkl')
        if os.path.exists(kmeans_path):
            data = joblib.load(kmeans_path)
            self.kmeans_model = data['model']
            self.anomaly_cluster = data['anomaly_cluster']
            self.n_clusters = data['n_clusters']
            self.sigma_multiplier = data['sigma_multiplier']

        self.is_trained = True
        logger.info(f"Detection models loaded from {load_dir}")


# =============================================================================
# Full Detection Pipeline
# =============================================================================
def detection_pipeline(data_path, sigma=2.0, n_clusters=4):
    """
    Run the complete detection pipeline:
    1. Preprocess data
    2. Train detector
    3. Run detection
    4. Evaluate (if labels available)

    Args:
        data_path (str): Path to traffic CSV data.
        sigma (float): Sigma multiplier for threshold detection.
        n_clusters (int): Number of K-Means clusters.

    Returns:
        tuple: (detector, results, metrics)
    """
    from preprocess import preprocess_pipeline

    logger.info("\n" + "="*60)
    logger.info("  ANOMALY DETECTION PIPELINE")
    logger.info("="*60)

    # Step 1: Preprocess
    logger.info("\n📦 Step 1: Preprocessing data...")
    preprocessor, X, features, labels = preprocess_pipeline(data_path)

    # Step 2: Split data (70% train, 30% test)
    logger.info("\n📊 Step 2: Splitting data (70/30)...")
    np.random.seed(42)
    n = len(X)
    indices = np.random.permutation(n)
    split = int(0.7 * n)

    X_train, X_test = X[indices[:split]], X[indices[split:]]
    labels_train = labels[indices[:split]] if labels is not None else None
    labels_test = labels[indices[split:]] if labels is not None else None

    logger.info(f"  Train: {len(X_train)} samples")
    logger.info(f"  Test:  {len(X_test)} samples")

    # Step 3: Train detector
    logger.info("\n🔧 Step 3: Training detector...")
    detector = AnomalyDetector(sigma_multiplier=sigma, n_clusters=n_clusters)
    detector.train(X_train, features, labels_train)

    # Step 4: Detect on test set
    logger.info("\n🔍 Step 4: Running detection on test set...")
    results = detector.detect(X_test, features)

    # Step 5: Evaluate
    metrics = None
    if labels_test is not None:
        logger.info("\n📈 Step 5: Evaluating performance...")
        metrics = detector.evaluate(results['predictions'], labels_test)

    # Step 6: Save models
    logger.info("\n💾 Step 6: Saving models...")
    detector.save_model()

    return detector, results, metrics


# =============================================================================
# CLI Entry Point
# =============================================================================
if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='Anomaly Detection Engine')
    parser.add_argument('input', help='Input CSV file path')
    parser.add_argument('-s', '--sigma', type=float, default=2.0,
                        help='Sigma multiplier for threshold detection')
    parser.add_argument('-k', '--clusters', type=int, default=4,
                        help='Number of K-Means clusters')

    args = parser.parse_args()

    detector, results, metrics = detection_pipeline(
        args.input,
        sigma=args.sigma,
        n_clusters=args.clusters,
    )

    print(f"\n✅ Detection complete. Results saved to {BASELINE_DIR}")
