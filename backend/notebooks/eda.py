"""
eda.py — Exploratory Data Analysis Script
============================================
Performs EDA on the network traffic dataset and generates
visualizations for understanding traffic patterns.

Run: python notebooks/eda.py [--input data/processed/sample_traffic.csv]

Part of: Anomaly-Based Network Traffic Monitoring System
Course: BTP2CSE315 | IILM University | 2025-26
"""

import os
import sys
import argparse
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')  # Non-interactive backend
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src'))

from capture import generate_sample_data

# Configure plot style
plt.style.use('dark_background')
sns.set_theme(style="darkgrid")
COLORS = {
    'blue': '#00d4ff',
    'green': '#00ff88',
    'purple': '#a855f7',
    'amber': '#ffaa00',
    'red': '#ff4466',
    'bg': '#0c1222',
}


def load_or_generate_data(input_path=None):
    """Load existing data or generate sample data."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    processed_dir = os.path.join(base_dir, 'data', 'processed')

    if input_path and os.path.exists(input_path):
        df = pd.read_csv(input_path)
        print(f"Loaded {len(df)} records from {input_path}")
    else:
        default_path = os.path.join(processed_dir, 'sample_traffic.csv')
        if os.path.exists(default_path):
            df = pd.read_csv(default_path)
            print(f"Loaded {len(df)} records from {default_path}")
        else:
            print("Generating sample data...")
            df = generate_sample_data(num_records=5000, attack_ratio=0.15, output_path=default_path)
            print(f"Generated {len(df)} records")

    return df


def plot_dataset_overview(df, output_dir):
    """Plot 1: Dataset overview — shape, nulls, dtypes."""
    print("\n" + "="*60)
    print("  DATASET OVERVIEW")
    print("="*60)
    print(f"  Shape: {df.shape}")
    print(f"  Columns: {list(df.columns)}")
    print(f"\n  Data Types:")
    print(df.dtypes.to_string())
    print(f"\n  Null Values:")
    print(df.isnull().sum().to_string())
    print(f"\n  Statistical Summary:")
    print(df.describe().to_string())
    print("="*60)


def plot_label_distribution(df, output_dir):
    """Plot 2: Normal vs Attack distribution."""
    if 'label' not in df.columns:
        print("No 'label' column found, skipping label distribution plot.")
        return

    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    fig.patch.set_facecolor(COLORS['bg'])

    # Pie chart
    label_counts = df['label'].value_counts()
    colors = [COLORS['green'], COLORS['red']]
    axes[0].pie(label_counts, labels=label_counts.index, autopct='%1.1f%%',
                colors=colors, startangle=90, textprops={'color': 'white', 'fontsize': 12})
    axes[0].set_title('Traffic Label Distribution', color='white', fontsize=14, fontweight='bold')

    # Bar chart
    axes[1].bar(label_counts.index, label_counts.values, color=colors, edgecolor='white', linewidth=0.5)
    axes[1].set_title('Sample Counts', color='white', fontsize=14, fontweight='bold')
    axes[1].set_ylabel('Count', color='white')
    for i, v in enumerate(label_counts.values):
        axes[1].text(i, v + 20, str(v), ha='center', color='white', fontweight='bold')

    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '01_label_distribution.png'), dpi=150, bbox_inches='tight',
                facecolor=COLORS['bg'])
    plt.close()
    print("✓ Saved: 01_label_distribution.png")


def plot_protocol_distribution(df, output_dir):
    """Plot 3: Protocol distribution."""
    if 'protocol' not in df.columns:
        return

    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    fig.patch.set_facecolor(COLORS['bg'])

    # Overall protocol distribution
    proto_counts = df['protocol'].value_counts()
    color_map = ['#00d4ff', '#00ff88', '#a855f7', '#ffaa00', '#ff4466', '#8892a4', '#6366f1', '#ec4899']
    axes[0].barh(proto_counts.index, proto_counts.values,
                  color=color_map[:len(proto_counts)], edgecolor='white', linewidth=0.5)
    axes[0].set_title('Protocol Distribution (All Traffic)', color='white', fontsize=14, fontweight='bold')
    axes[0].set_xlabel('Count', color='white')

    # Protocol by label
    if 'label' in df.columns:
        proto_label = df.groupby(['protocol', 'label']).size().unstack(fill_value=0)
        proto_label.plot(kind='barh', stacked=True, ax=axes[1],
                          color=[COLORS['green'], COLORS['red']], edgecolor='white', linewidth=0.5)
        axes[1].set_title('Protocol by Label', color='white', fontsize=14, fontweight='bold')
        axes[1].legend(facecolor=COLORS['bg'], edgecolor='white', labelcolor='white')

    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '02_protocol_distribution.png'), dpi=150, bbox_inches='tight',
                facecolor=COLORS['bg'])
    plt.close()
    print("✓ Saved: 02_protocol_distribution.png")


def plot_attack_types(df, output_dir):
    """Plot 4: Attack type breakdown."""
    if 'attack_type' not in df.columns or 'label' not in df.columns:
        return

    attack_df = df[df['label'] == 'attack']
    if len(attack_df) == 0:
        return

    fig, ax = plt.subplots(figsize=(10, 6))
    fig.patch.set_facecolor(COLORS['bg'])

    attack_counts = attack_df['attack_type'].value_counts()
    bars = ax.barh(attack_counts.index, attack_counts.values,
                    color=COLORS['red'], alpha=0.8, edgecolor='white', linewidth=0.5)
    ax.set_title('Attack Type Distribution', color='white', fontsize=14, fontweight='bold')
    ax.set_xlabel('Count', color='white')

    for bar, v in zip(bars, attack_counts.values):
        ax.text(v + 2, bar.get_y() + bar.get_height()/2, str(v),
                ha='left', va='center', color='white', fontweight='bold')

    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '03_attack_types.png'), dpi=150, bbox_inches='tight',
                facecolor=COLORS['bg'])
    plt.close()
    print("✓ Saved: 03_attack_types.png")


def plot_packet_size_distribution(df, output_dir):
    """Plot 5: Packet size distribution."""
    if 'packet_size' not in df.columns:
        return

    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    fig.patch.set_facecolor(COLORS['bg'])

    # Histogram
    axes[0].hist(df['packet_size'], bins=50, color=COLORS['blue'], alpha=0.7, edgecolor='white', linewidth=0.5)
    axes[0].set_title('Packet Size Distribution', color='white', fontsize=14, fontweight='bold')
    axes[0].set_xlabel('Packet Size (bytes)', color='white')
    axes[0].set_ylabel('Frequency', color='white')

    # By label
    if 'label' in df.columns:
        normal = df[df['label'] == 'normal']['packet_size']
        attack = df[df['label'] == 'attack']['packet_size']
        axes[1].hist(normal, bins=40, alpha=0.6, color=COLORS['green'], label='Normal', edgecolor='white', linewidth=0.3)
        axes[1].hist(attack, bins=40, alpha=0.6, color=COLORS['red'], label='Attack', edgecolor='white', linewidth=0.3)
        axes[1].set_title('Packet Size by Label', color='white', fontsize=14, fontweight='bold')
        axes[1].legend(facecolor=COLORS['bg'], edgecolor='white', labelcolor='white')
        axes[1].set_xlabel('Packet Size (bytes)', color='white')

    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '04_packet_size_dist.png'), dpi=150, bbox_inches='tight',
                facecolor=COLORS['bg'])
    plt.close()
    print("✓ Saved: 04_packet_size_dist.png")


def plot_feature_correlations(df, output_dir):
    """Plot 6: Feature correlation heatmap."""
    numeric_cols = ['packet_size', 'packet_count', 'byte_count', 'flow_duration',
                     'src_port', 'dst_port', 'ttl']
    available = [c for c in numeric_cols if c in df.columns]

    if len(available) < 3:
        return

    fig, ax = plt.subplots(figsize=(10, 8))
    fig.patch.set_facecolor(COLORS['bg'])

    corr = df[available].corr()
    mask = np.triu(np.ones_like(corr, dtype=bool))

    sns.heatmap(corr, mask=mask, annot=True, fmt='.2f', cmap='coolwarm',
                ax=ax, center=0, square=True,
                linewidths=0.5, cbar_kws={'shrink': 0.8})
    ax.set_title('Feature Correlation Heatmap', color='white', fontsize=14, fontweight='bold')

    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '05_correlation_heatmap.png'), dpi=150, bbox_inches='tight',
                facecolor=COLORS['bg'])
    plt.close()
    print("✓ Saved: 05_correlation_heatmap.png")


def plot_box_plots(df, output_dir):
    """Plot 7: Box plots for key features by label."""
    if 'label' not in df.columns:
        return

    features = ['packet_size', 'packet_count', 'byte_count', 'flow_duration']
    available = [f for f in features if f in df.columns]

    if not available:
        return

    fig, axes = plt.subplots(1, len(available), figsize=(5 * len(available), 5))
    fig.patch.set_facecolor(COLORS['bg'])

    if len(available) == 1:
        axes = [axes]

    for ax, feature in zip(axes, available):
        sns.boxplot(x='label', y=feature, data=df, ax=ax,
                     palette={'normal': COLORS['green'], 'attack': COLORS['red']})
        ax.set_title(feature, color='white', fontsize=12, fontweight='bold')

    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '06_box_plots.png'), dpi=150, bbox_inches='tight',
                facecolor=COLORS['bg'])
    plt.close()
    print("✓ Saved: 06_box_plots.png")


def plot_scatter(df, output_dir):
    """Plot 8: Scatter plot of key feature pairs."""
    if 'packet_size' not in df.columns or 'packet_count' not in df.columns:
        return

    fig, ax = plt.subplots(figsize=(10, 7))
    fig.patch.set_facecolor(COLORS['bg'])

    if 'label' in df.columns:
        normal = df[df['label'] == 'normal']
        attack = df[df['label'] == 'attack']
        ax.scatter(normal['packet_size'], normal['packet_count'], c=COLORS['blue'],
                    alpha=0.4, s=10, label='Normal')
        ax.scatter(attack['packet_size'], attack['packet_count'], c=COLORS['red'],
                    alpha=0.7, s=20, label='Attack', marker='x')
        ax.legend(facecolor=COLORS['bg'], edgecolor='white', labelcolor='white')
    else:
        ax.scatter(df['packet_size'], df['packet_count'], c=COLORS['blue'], alpha=0.5, s=10)

    ax.set_title('Packet Size vs Packet Count', color='white', fontsize=14, fontweight='bold')
    ax.set_xlabel('Packet Size (bytes)', color='white')
    ax.set_ylabel('Packet Count', color='white')

    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, '07_scatter_size_count.png'), dpi=150, bbox_inches='tight',
                facecolor=COLORS['bg'])
    plt.close()
    print("✓ Saved: 07_scatter_size_count.png")


def run_eda(input_path=None, output_dir=None):
    """Run full EDA and generate all plots."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    if output_dir is None:
        output_dir = os.path.join(base_dir, 'notebooks', 'plots')
    os.makedirs(output_dir, exist_ok=True)

    print(f"\n{'='*60}")
    print(f"  EXPLORATORY DATA ANALYSIS")
    print(f"  Anomaly-Based Network Traffic Monitoring System")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}")

    # Load data
    df = load_or_generate_data(input_path)

    # Generate all plots
    plot_dataset_overview(df, output_dir)
    plot_label_distribution(df, output_dir)
    plot_protocol_distribution(df, output_dir)
    plot_attack_types(df, output_dir)
    plot_packet_size_distribution(df, output_dir)
    plot_feature_correlations(df, output_dir)
    plot_box_plots(df, output_dir)
    plot_scatter(df, output_dir)

    print(f"\n✅ EDA complete! All plots saved to: {output_dir}")
    print(f"   Generated {len(os.listdir(output_dir))} visualization files.")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Exploratory Data Analysis')
    parser.add_argument('--input', '-i', help='Input CSV file path')
    parser.add_argument('--output', '-o', help='Output directory for plots')

    args = parser.parse_args()
    run_eda(input_path=args.input, output_dir=args.output)
