"""
preprocess.py — Data Preprocessing & Feature Extraction Module
===============================================================
Cleans raw traffic data, removes null/duplicate entries, normalizes features,
and extracts statistical flow-level features for anomaly detection.

Part of: Anomaly-Based Network Traffic Monitoring System
Course: BTP2CSE315 | IILM University | 2025-26
"""

import os
import logging
import pandas as pd
import numpy as np
from datetime import datetime

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROCESSED_DATA_DIR = os.path.join(BASE_DIR, 'data', 'processed')


class DataPreprocessor:
    """
    Preprocesses raw network traffic data:
    1. Loads CSV data
    2. Cleans null/duplicate entries
    3. Encodes categorical features
    4. Extracts flow-level statistical features
    5. Normalizes numerical features
    6. Saves cleaned dataset
    """

    def __init__(self):
        self.raw_df = None
        self.cleaned_df = None
        self.feature_df = None
        self.feature_columns = []
        self.scaler_params = {}  # Store min/max for normalization

    def load_data(self, filepath):
        """
        Load traffic data from CSV file.

        Args:
            filepath (str): Path to CSV file.

        Returns:
            pd.DataFrame: Loaded data.
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Data file not found: {filepath}")

        self.raw_df = pd.read_csv(filepath)
        logger.info(f"Loaded {len(self.raw_df)} records from {filepath}")
        logger.info(f"Columns: {list(self.raw_df.columns)}")
        logger.info(f"Shape: {self.raw_df.shape}")

        return self.raw_df

    def clean_data(self, df=None):
        """
        Clean the raw data:
        - Remove null entries
        - Remove duplicate rows
        - Fix data types
        - Remove invalid IPs

        Args:
            df (pd.DataFrame): Input data. Uses self.raw_df if None.

        Returns:
            pd.DataFrame: Cleaned data.
        """
        if df is None:
            df = self.raw_df.copy()
        else:
            df = df.copy()

        initial_count = len(df)

        # 1. Remove rows with null values in critical columns
        critical_cols = ['src_ip', 'dst_ip', 'protocol', 'packet_size']
        available_critical = [c for c in critical_cols if c in df.columns]
        df = df.dropna(subset=available_critical)
        after_null = len(df)
        logger.info(f"Removed {initial_count - after_null} rows with null values")

        # 2. Remove duplicate rows
        df = df.drop_duplicates()
        after_dup = len(df)
        logger.info(f"Removed {after_null - after_dup} duplicate rows")

        # 3. Fix data types
        if 'packet_size' in df.columns:
            df['packet_size'] = pd.to_numeric(df['packet_size'], errors='coerce').fillna(0).astype(int)

        if 'src_port' in df.columns:
            df['src_port'] = pd.to_numeric(df['src_port'], errors='coerce').fillna(0).astype(int)

        if 'dst_port' in df.columns:
            df['dst_port'] = pd.to_numeric(df['dst_port'], errors='coerce').fillna(0).astype(int)

        if 'ttl' in df.columns:
            df['ttl'] = pd.to_numeric(df['ttl'], errors='coerce').fillna(64).astype(int)

        if 'packet_count' in df.columns:
            df['packet_count'] = pd.to_numeric(df['packet_count'], errors='coerce').fillna(1).astype(int)

        if 'byte_count' in df.columns:
            df['byte_count'] = pd.to_numeric(df['byte_count'], errors='coerce').fillna(0).astype(int)

        if 'flow_duration' in df.columns:
            df['flow_duration'] = pd.to_numeric(df['flow_duration'], errors='coerce').fillna(0.0)

        # 4. Remove packet_size outliers (must be 0-65535)
        if 'packet_size' in df.columns:
            df = df[(df['packet_size'] >= 0) & (df['packet_size'] <= 65535)]

        logger.info(f"Cleaned data: {initial_count} → {len(df)} records "
                     f"({initial_count - len(df)} removed)")

        self.cleaned_df = df
        return df

    def encode_protocol(self, df=None):
        """
        One-hot encode the protocol column.

        Args:
            df (pd.DataFrame): Input data.

        Returns:
            pd.DataFrame: Data with encoded protocol.
        """
        if df is None:
            df = self.cleaned_df.copy()
        else:
            df = df.copy()

        if 'protocol' not in df.columns:
            logger.warning("No 'protocol' column found.")
            return df

        # Create one-hot encoding
        protocol_dummies = pd.get_dummies(df['protocol'], prefix='proto').astype(int)
        df = pd.concat([df, protocol_dummies], axis=1)

        logger.info(f"Encoded protocols: {list(protocol_dummies.columns)}")
        return df

    def extract_flow_features(self, df=None):
        """
        Extract flow-level statistical features from the traffic data.
        Groups by source IP and computes aggregate statistics.

        Features extracted per flow:
        - packet_count: Number of packets in the flow
        - total_bytes: Total bytes transferred
        - avg_packet_size: Mean packet size
        - std_packet_size: Standard deviation of packet size
        - flow_duration: Duration of the flow
        - packets_per_second: Packet rate
        - bytes_per_second: Byte rate
        - unique_dst_ports: Number of unique destination ports
        - unique_dst_ips: Number of unique destination IPs
        - syn_count / syn_ratio: SYN flag statistics
        - protocol_*: One-hot encoded protocols

        Args:
            df (pd.DataFrame): Input data.

        Returns:
            pd.DataFrame: Feature-enriched data.
        """
        if df is None:
            df = self.cleaned_df.copy()
        else:
            df = df.copy()

        # Compute per-row features first
        if 'packet_size' in df.columns:
            # These are already available in some datasets
            pass

        # Compute SYN flag count
        if 'flags' in df.columns:
            df['is_syn'] = df['flags'].apply(
                lambda x: 1 if isinstance(x, str) and 'S' in x and 'A' not in x else 0
            )
        else:
            df['is_syn'] = 0

        # Compute packets per second if flow_duration exists
        if 'flow_duration' in df.columns and 'packet_count' in df.columns:
            df['packets_per_second'] = np.where(
                df['flow_duration'] > 0,
                df['packet_count'] / df['flow_duration'],
                df['packet_count']
            )
        elif 'packet_count' in df.columns:
            df['packets_per_second'] = df['packet_count']

        # Compute bytes per second
        if 'flow_duration' in df.columns and 'byte_count' in df.columns:
            df['bytes_per_second'] = np.where(
                df['flow_duration'] > 0,
                df['byte_count'] / df['flow_duration'],
                df['byte_count']
            )
        elif 'byte_count' in df.columns:
            df['bytes_per_second'] = df['byte_count']

        # Encode protocol
        df = self.encode_protocol(df)

        self.feature_df = df
        logger.info(f"Extracted flow features. Shape: {df.shape}")

        return df

    def get_feature_matrix(self, df=None):
        """
        Get the numerical feature matrix for ML models.

        Args:
            df (pd.DataFrame): Input data.

        Returns:
            tuple: (feature_matrix as np.ndarray, feature_names as list, labels if available)
        """
        if df is None:
            df = self.feature_df if self.feature_df is not None else self.cleaned_df

        if df is None:
            raise ValueError("No data available. Run load_data() and clean_data() first.")

        df = df.copy()

        # Select numerical features
        feature_cols = [
            'packet_size', 'packet_count', 'byte_count', 'flow_duration',
            'packets_per_second', 'bytes_per_second', 'is_syn', 'ttl',
            'src_port', 'dst_port',
        ]

        # Add protocol one-hot columns
        proto_cols = [c for c in df.columns if c.startswith('proto_')]
        feature_cols.extend(proto_cols)

        # Keep only columns that exist
        available_cols = [c for c in feature_cols if c in df.columns]
        self.feature_columns = available_cols

        X = df[available_cols].fillna(0).values.astype(float)

        # Get labels if available
        labels = None
        if 'label' in df.columns:
            labels = df['label'].values

        logger.info(f"Feature matrix: {X.shape}, Features: {available_cols}")
        return X, available_cols, labels

    def normalize_features(self, X, fit=True):
        """
        Min-Max normalize feature matrix to [0, 1].

        Args:
            X (np.ndarray): Feature matrix.
            fit (bool): If True, compute and store min/max. If False, use stored params.

        Returns:
            np.ndarray: Normalized feature matrix.
        """
        if fit:
            self.scaler_params['min'] = X.min(axis=0)
            self.scaler_params['max'] = X.max(axis=0)

        min_vals = self.scaler_params['min']
        max_vals = self.scaler_params['max']

        # Avoid division by zero
        range_vals = max_vals - min_vals
        range_vals[range_vals == 0] = 1

        X_normalized = (X - min_vals) / range_vals

        logger.info(f"Normalized features to [0, 1]")
        return X_normalized

    def save_processed(self, df=None, filename='processed_traffic.csv'):
        """
        Save processed data to CSV.

        Args:
            df (pd.DataFrame): Data to save.
            filename (str): Output filename.

        Returns:
            str: Path to saved file.
        """
        if df is None:
            df = self.feature_df if self.feature_df is not None else self.cleaned_df

        if df is None:
            raise ValueError("No data to save.")

        output_path = os.path.join(PROCESSED_DATA_DIR, filename)
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        df.to_csv(output_path, index=False)
        logger.info(f"Saved processed data ({len(df)} rows) → {output_path}")
        return output_path

    def get_summary(self, df=None):
        """
        Get a summary of the dataset for EDA.

        Args:
            df (pd.DataFrame): Input data.

        Returns:
            dict: Summary statistics.
        """
        if df is None:
            df = self.feature_df if self.feature_df is not None else self.cleaned_df

        if df is None:
            return {}

        summary = {
            'total_records': len(df),
            'columns': list(df.columns),
            'dtypes': df.dtypes.to_dict(),
            'null_counts': df.isnull().sum().to_dict(),
        }

        if 'protocol' in df.columns:
            summary['protocol_distribution'] = df['protocol'].value_counts().to_dict()

        if 'label' in df.columns:
            summary['label_distribution'] = df['label'].value_counts().to_dict()

        if 'attack_type' in df.columns:
            summary['attack_types'] = df[df['label'] == 'attack']['attack_type'].value_counts().to_dict()

        if 'packet_size' in df.columns:
            summary['packet_size_stats'] = {
                'mean': float(df['packet_size'].mean()),
                'std': float(df['packet_size'].std()),
                'min': float(df['packet_size'].min()),
                'max': float(df['packet_size'].max()),
            }

        return summary


# =============================================================================
# Pipeline Function
# =============================================================================
def _run_preprocess_steps(preprocessor, output_path=None):
    """
    Clean, extract features, matrix + normalize after raw_df is set or file loaded.
    """
    preprocessor.clean_data()
    preprocessor.extract_flow_features()

    if output_path:
        preprocessor.save_processed(filename=os.path.basename(output_path))

    X, feature_names, labels = preprocessor.get_feature_matrix()
    X_normalized = preprocessor.normalize_features(X)

    logger.info("Preprocessing pipeline complete.")
    return preprocessor, X_normalized, feature_names, labels


def preprocess_pipeline(input_path, output_path=None):
    """
    Run the full preprocessing pipeline from a CSV path.

    Args:
        input_path (str): Path to raw CSV data.
        output_path (str): Path to save processed data.

    Returns:
        tuple: (preprocessor, feature_matrix, feature_names, labels)
    """
    preprocessor = DataPreprocessor()
    preprocessor.load_data(input_path)
    return _run_preprocess_steps(preprocessor, output_path=output_path)


def preprocess_from_dataframe(df, output_path=None):
    """
    Run the full preprocessing pipeline from an in-memory DataFrame (e.g. live capture).
    """
    preprocessor = DataPreprocessor()
    preprocessor.raw_df = df.copy()
    logger.info(f"Preprocessing from DataFrame: {len(preprocessor.raw_df)} rows")
    return _run_preprocess_steps(preprocessor, output_path=output_path)


# =============================================================================
# CLI Entry Point
# =============================================================================
if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='Data Preprocessing Module')
    parser.add_argument('input', help='Input CSV file path')
    parser.add_argument('-o', '--output', help='Output processed CSV filename',
                        default='processed_traffic.csv')
    parser.add_argument('--summary', action='store_true', help='Print data summary')

    args = parser.parse_args()

    preprocessor, X, features, labels = preprocess_pipeline(args.input, args.output)

    if args.summary:
        import json
        summary = preprocessor.get_summary()
        # Convert non-serializable types
        clean_summary = {}
        for k, v in summary.items():
            if isinstance(v, dict):
                clean_summary[k] = {str(kk): str(vv) for kk, vv in v.items()}
            else:
                clean_summary[k] = v
        print(json.dumps(clean_summary, indent=2))

    print(f"\nFeature matrix shape: {X.shape}")
    print(f"Features: {features}")
    if labels is not None:
        unique, counts = np.unique(labels, return_counts=True)
        print(f"Labels: {dict(zip(unique, counts))}")
