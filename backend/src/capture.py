"""
capture.py — Packet Capture Module
====================================
Captures live network traffic using Scapy and saves it as .pcap files.
Also provides functionality to parse captured .pcap files into structured CSV data.

Part of: Anomaly-Based Network Traffic Monitoring System
Course: BTP2CSE315 | IILM University | 2025-26
"""

import os
import csv
import time
import logging
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import sniff, rdpcap, wrpcap, IP, TCP, UDP, ICMP, DNS
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[WARNING] Scapy not installed. Live capture disabled. Install with: pip install scapy")

import pandas as pd

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

# Default paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW_DATA_DIR = os.path.join(BASE_DIR, 'data', 'raw')
PROCESSED_DATA_DIR = os.path.join(BASE_DIR, 'data', 'processed')


def get_default_capture_interface():
    """
    Return the interface used by the default IPv4 route (typical when traffic
    egresses over Wi‑Fi). Falls back to Scapy's default interface.

    This is IP-level capture on that NIC (not 802.11 monitor mode).

    Returns:
        str | None: Interface name, e.g. ``en0`` (macOS), ``wlan0`` (Linux),
        or a Windows Npcap adapter name.
    """
    if not SCAPY_AVAILABLE:
        return None

    try:
        from scapy.all import conf as _conf

        rt = _conf.route.route('0.0.0.0')
        if rt is not None and len(rt) >= 4 and rt[3]:
            return rt[3]
    except Exception as exc:  # noqa: BLE001 — best-effort across OSes
        logger.debug('Could not resolve default route iface: %s', exc)

    try:
        from scapy.all import conf as _conf

        iface = _conf.iface
        if iface is not None:
            return iface.name if hasattr(iface, 'name') else str(iface)
    except Exception:
        pass

    return None


def packet_dataframe_to_flows(packet_df: pd.DataFrame) -> pd.DataFrame:
    """
    Aggregate packet-level rows (from ``extract_features``) into flow-level rows
    compatible with the preprocessing pipeline (packet_count, byte_count, etc.).

    Computes flow-level features used by the ML pipeline:
    - syn_count / ack_count / syn_ack_ratio  → SYN flood detection
    - failed_connections (RST count)         → Brute force detection
    - dns_requests                           → DNS amplification detection
    - tcp_flag_diversity                     → Suspicious behaviour detection
    """
    if packet_df.empty:
        return pd.DataFrame()

    df = packet_df.copy()
    if 'timestamp' not in df.columns:
        return pd.DataFrame()

    df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
    df = df.dropna(subset=['timestamp'])

    for col in ('src_port', 'dst_port'):
        if col not in df.columns:
            df[col] = 0
        df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0).astype(int)

    for col in ('src_ip', 'dst_ip', 'protocol'):
        if col not in df.columns:
            df[col] = ''

    # ── TCP flag bitmask helpers ───────────────────────────────────────
    _FLAG_MAP = {'F': 0x01, 'S': 0x02, 'R': 0x04, 'P': 0x08,
                 'A': 0x10, 'U': 0x20, 'E': 0x40, 'C': 0x80}

    def _flags_int(flags_str):
        if not isinstance(flags_str, str):
            return 0
        val = 0
        for ch in flags_str:
            val |= _FLAG_MAP.get(ch, 0)
        return val

    rows = []
    group_keys = ['src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol']
    for _, sub in df.groupby(group_keys, dropna=False):
        sub = sub.sort_values('timestamp')
        ts_min = sub['timestamp'].min()
        ts_max = sub['timestamp'].max()
        dur = (ts_max - ts_min).total_seconds()
        if dur <= 0:
            dur = 0.001

        pkt_count = len(sub)

        ttl_vals = sub['ttl'].dropna() if 'ttl' in sub.columns else pd.Series(dtype=float)
        ttl_mean = int(round(ttl_vals.mean())) if len(ttl_vals) > 0 else 64

        # ── Flag-based features ────────────────────────────────────
        syn_count = 0
        ack_count = 0
        rst_count = 0
        unique_flags = set()

        if 'flags' in sub.columns:
            for f in sub['flags']:
                bits = _flags_int(f)
                if bits & 0x02:
                    syn_count += 1
                if bits & 0x10:
                    ack_count += 1
                if bits & 0x04:
                    rst_count += 1
                if isinstance(f, str) and f:
                    unique_flags.update(f)

        syn_ack_ratio = syn_count / (ack_count + 1)

        # ── DNS requests ───────────────────────────────────────────
        protocol_val = sub['protocol'].iloc[0]
        dns_requests = int((sub['protocol'].str.upper() == 'DNS').sum()) if 'protocol' in sub.columns else 0

        rows.append({
            'timestamp': ts_max,
            'src_ip': sub['src_ip'].iloc[0],
            'dst_ip': sub['dst_ip'].iloc[0],
            'src_port': int(sub['src_port'].iloc[0]),
            'dst_port': int(sub['dst_port'].iloc[0]),
            'protocol': protocol_val,
            'packet_size': int(round(sub['packet_size'].mean())) if 'packet_size' in sub.columns else 0,
            'ttl': ttl_mean,
            'flags': sub.sort_values('timestamp')['flags'].iloc[0]
            if 'flags' in sub.columns
            else '',
            'packet_count': pkt_count,
            'byte_count': int(sub['packet_size'].sum()) if 'packet_size' in sub.columns else 0,
            'flow_duration': round(dur, 6),
            # ── New flow-level features ───────────────────────────
            'syn_count': syn_count,
            'ack_count': ack_count,
            'syn_ack_ratio': round(syn_ack_ratio, 4),
            'failed_connections': rst_count,
            'dns_requests': dns_requests,
            'tcp_flag_diversity': len(unique_flags),
            'label': 'normal',
            'attack_type': 'none',
        })

    return pd.DataFrame(rows)


class PacketCapture:
    """
    Captures live network packets using Scapy.
    Saves raw packets as .pcap files and extracts features into CSV.
    """

    def __init__(self, interface=None, output_dir=None):
        """
        Initialize the packet capture module.

        Args:
            interface (str): Network interface to capture on (e.g., 'en0', 'eth0').
                             If None, Scapy will use the default interface.
            output_dir (str): Directory to save .pcap files. Defaults to data/raw/.
        """
        self.interface = interface
        self.output_dir = output_dir or RAW_DATA_DIR
        self.packets = []
        self.capture_start = None
        self.capture_end = None

        # Ensure output directory exists
        os.makedirs(self.output_dir, exist_ok=True)

    def capture_live(self, duration=60, packet_count=None, bpf_filter=None):
        """
        Capture live network traffic.

        Args:
            duration (int): Duration in seconds to capture. Default 60.
            packet_count (int): Max number of packets to capture. None = unlimited.
            bpf_filter (str): Berkeley Packet Filter string (e.g., 'tcp port 80').

        Returns:
            list: List of captured packets.
        """
        if not SCAPY_AVAILABLE:
            raise RuntimeError("Scapy is not installed. Run: pip install scapy")

        logger.info(f"Starting live capture on interface={self.interface or 'default'}, "
                     f"duration={duration}s, filter={bpf_filter or 'none'}")

        self.capture_start = datetime.now()

        try:
            self.packets = sniff(
                iface=self.interface,
                timeout=duration,
                count=packet_count or 0,
                filter=bpf_filter,
                store=True,
            )
        except PermissionError:
            logger.error("Permission denied. Run with sudo for live capture.")
            raise
        except Exception as e:
            logger.error(f"Capture error: {e}")
            raise

        self.capture_end = datetime.now()
        logger.info(f"Captured {len(self.packets)} packets in "
                     f"{(self.capture_end - self.capture_start).total_seconds():.1f}s")

        return self.packets

    def save_pcap(self, filename=None):
        """
        Save captured packets to a .pcap file.

        Args:
            filename (str): Output filename. Auto-generated if None.

        Returns:
            str: Path to the saved .pcap file.
        """
        if not self.packets:
            logger.warning("No packets to save.")
            return None

        if filename is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"capture_{timestamp}.pcap"

        filepath = os.path.join(self.output_dir, filename)
        wrpcap(filepath, self.packets)
        logger.info(f"Saved {len(self.packets)} packets to {filepath}")
        return filepath

    def load_pcap(self, filepath):
        """
        Load packets from an existing .pcap file.

        Args:
            filepath (str): Path to .pcap file.

        Returns:
            list: Loaded packets.
        """
        if not SCAPY_AVAILABLE:
            raise RuntimeError("Scapy is not installed.")

        if not os.path.exists(filepath):
            raise FileNotFoundError(f"PCAP file not found: {filepath}")

        self.packets = rdpcap(filepath)
        logger.info(f"Loaded {len(self.packets)} packets from {filepath}")
        return self.packets

    def extract_features(self, packets=None):
        """
        Extract network features from packets into a structured format.

        Features extracted per packet:
        - timestamp: Capture time
        - src_ip: Source IP address
        - dst_ip: Destination IP address
        - src_port: Source port
        - dst_port: Destination port
        - protocol: Protocol name (TCP/UDP/ICMP/DNS/Other)
        - packet_size: Total packet size in bytes
        - ttl: Time-to-live
        - flags: TCP flags (if applicable)

        Args:
            packets: List of packets. Uses self.packets if None.

        Returns:
            pd.DataFrame: DataFrame with extracted features.
        """
        if packets is None:
            packets = self.packets

        if not packets:
            logger.warning("No packets to extract features from.")
            return pd.DataFrame()

        records = []

        for pkt in packets:
            record = {
                'timestamp': float(pkt.time),
                'src_ip': None,
                'dst_ip': None,
                'src_port': None,
                'dst_port': None,
                'protocol': 'Other',
                'packet_size': len(pkt),
                'ttl': None,
                'flags': None,
            }

            # Extract IP layer
            if IP in pkt:
                record['src_ip'] = pkt[IP].src
                record['dst_ip'] = pkt[IP].dst
                record['ttl'] = pkt[IP].ttl

                # Extract TCP
                if TCP in pkt:
                    record['protocol'] = 'TCP'
                    record['src_port'] = pkt[TCP].sport
                    record['dst_port'] = pkt[TCP].dport
                    record['flags'] = str(pkt[TCP].flags)

                    # Check for HTTP
                    if pkt[TCP].dport in (80, 8080) or pkt[TCP].sport in (80, 8080):
                        record['protocol'] = 'HTTP'
                    elif pkt[TCP].dport == 443 or pkt[TCP].sport == 443:
                        record['protocol'] = 'HTTPS'
                    elif pkt[TCP].dport == 22 or pkt[TCP].sport == 22:
                        record['protocol'] = 'SSH'
                    elif pkt[TCP].dport == 21 or pkt[TCP].sport == 21:
                        record['protocol'] = 'FTP'

                # Extract UDP
                elif UDP in pkt:
                    record['protocol'] = 'UDP'
                    record['src_port'] = pkt[UDP].sport
                    record['dst_port'] = pkt[UDP].dport

                    # Check for DNS
                    if pkt[UDP].dport == 53 or pkt[UDP].sport == 53:
                        record['protocol'] = 'DNS'

                # Extract ICMP
                elif ICMP in pkt:
                    record['protocol'] = 'ICMP'

            records.append(record)

        df = pd.DataFrame(records)

        # Convert timestamp to datetime
        df['timestamp'] = pd.to_datetime(df['timestamp'], unit='s')

        logger.info(f"Extracted features from {len(df)} packets. "
                     f"Protocols: {df['protocol'].value_counts().to_dict()}")

        return df

    def packets_to_csv(self, output_path=None, packets=None):
        """
        Extract features and save to CSV.

        Args:
            output_path (str): Output CSV path. Auto-generated if None.
            packets: Packets to process. Uses self.packets if None.

        Returns:
            str: Path to saved CSV file.
        """
        df = self.extract_features(packets)

        if df.empty:
            logger.warning("No data to save.")
            return None

        if output_path is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_path = os.path.join(PROCESSED_DATA_DIR, f"traffic_{timestamp}.csv")

        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        df.to_csv(output_path, index=False)
        logger.info(f"Saved {len(df)} records to {output_path}")

        return output_path


def generate_sample_data(num_records=5000, attack_ratio=0.15, output_path=None):
    """
    Generate synthetic network traffic data for testing.
    Creates a mix of normal traffic and simulated attack traffic.

    Args:
        num_records (int): Total records to generate.
        attack_ratio (float): Fraction of records that are attacks.
        output_path (str): Output CSV path.

    Returns:
        pd.DataFrame: Generated traffic data.
    """
    import numpy as np

    np.random.seed(42)

    normal_count = int(num_records * (1 - attack_ratio))
    attack_count = num_records - normal_count

    records = []
    base_time = datetime.now()

    # --- Normal traffic ---
    normal_ips_src = [f"192.168.1.{i}" for i in range(1, 51)]
    normal_ips_dst = [f"10.0.0.{i}" for i in range(1, 21)]
    normal_protocols = ['TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS', 'ICMP']
    normal_protocol_weights = [0.3, 0.15, 0.2, 0.2, 0.1, 0.05]

    for i in range(normal_count):
        protocol = np.random.choice(normal_protocols, p=normal_protocol_weights)
        timestamp = base_time.timestamp() + i * np.random.uniform(0.01, 0.5)

        record = {
            'timestamp': datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S.%f'),
            'src_ip': np.random.choice(normal_ips_src),
            'dst_ip': np.random.choice(normal_ips_dst),
            'src_port': int(np.random.randint(1024, 65535)),
            'dst_port': _get_port_for_protocol(protocol),
            'protocol': protocol,
            'packet_size': int(np.clip(np.random.normal(500, 200), 64, 1500)),
            'ttl': int(np.random.choice([64, 128, 255])),
            'flags': _get_flags_for_protocol(protocol, is_attack=False),
            'flow_duration': round(np.random.exponential(2.0), 4),
            'packet_count': int(np.random.poisson(10) + 1),
            'byte_count': int(np.clip(np.random.normal(5000, 2000), 100, 20000)),
            'label': 'normal',
            'attack_type': 'none',
        }
        records.append(record)

    # --- Attack traffic ---
    attack_types = ['DoS', 'DDoS', 'Port Scan', 'Brute Force', 'SYN Flood', 'DNS Amplification']
    attacker_ips = ['45.33.32.156', '185.220.101.33', '91.240.118.172',
                    '23.129.64.210', '104.244.78.55', '78.46.89.102']

    for i in range(attack_count):
        attack_type = np.random.choice(attack_types)
        timestamp = base_time.timestamp() + (normal_count + i) * np.random.uniform(0.001, 0.1)

        record = _generate_attack_record(attack_type, timestamp, attacker_ips, normal_ips_dst, np)
        records.append(record)

    # Shuffle and create DataFrame
    np.random.shuffle(records)
    df = pd.DataFrame(records)

    # Sort by timestamp
    df = df.sort_values('timestamp').reset_index(drop=True)

    # Save to CSV
    if output_path is None:
        output_path = os.path.join(PROCESSED_DATA_DIR, 'sample_traffic.csv')

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    df.to_csv(output_path, index=False)
    logger.info(f"Generated {len(df)} sample records ({normal_count} normal, {attack_count} attack) → {output_path}")

    return df


def _get_port_for_protocol(protocol):
    """Return typical destination port for a protocol."""
    port_map = {
        'TCP': 8080, 'UDP': 5060, 'HTTP': 80, 'HTTPS': 443,
        'DNS': 53, 'ICMP': 0, 'SSH': 22, 'FTP': 21,
    }
    return port_map.get(protocol, 80)


def _get_flags_for_protocol(protocol, is_attack=False):
    """Return typical TCP flags."""
    import random
    if protocol in ('TCP', 'HTTP', 'HTTPS', 'SSH', 'FTP'):
        if is_attack:
            return random.choice(['S', 'S', 'S', 'R', 'F'])
        return random.choice(['SA', 'A', 'PA', 'FA', 'S'])
    return ''


def _generate_attack_record(attack_type, timestamp, attacker_ips, target_ips, np):
    """Generate a single attack traffic record based on type."""
    import random

    src_ip = np.random.choice(attacker_ips)
    dst_ip = np.random.choice(target_ips)

    base = {
        'timestamp': datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S.%f'),
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'label': 'attack',
        'attack_type': attack_type,
    }

    if attack_type == 'DoS':
        base.update({
            'src_port': int(np.random.randint(1024, 65535)),
            'dst_port': 80,
            'protocol': 'TCP',
            'packet_size': int(np.clip(np.random.normal(1200, 100), 800, 1500)),
            'ttl': 64,
            'flags': 'S',
            'flow_duration': round(np.random.uniform(0.001, 0.1), 4),
            'packet_count': int(np.random.randint(500, 5000)),
            'byte_count': int(np.random.randint(50000, 500000)),
        })
    elif attack_type == 'DDoS':
        base.update({
            'src_ip': f"{np.random.randint(1,255)}.{np.random.randint(1,255)}.{np.random.randint(1,255)}.{np.random.randint(1,255)}",
            'src_port': int(np.random.randint(1024, 65535)),
            'dst_port': random.choice([80, 443, 8080]),
            'protocol': 'TCP',
            'packet_size': int(np.clip(np.random.normal(800, 300), 64, 1500)),
            'ttl': int(np.random.choice([32, 64, 128])),
            'flags': 'S',
            'flow_duration': round(np.random.uniform(0.0001, 0.05), 4),
            'packet_count': int(np.random.randint(1000, 10000)),
            'byte_count': int(np.random.randint(100000, 1000000)),
        })
    elif attack_type == 'Port Scan':
        base.update({
            'src_port': int(np.random.randint(1024, 65535)),
            'dst_port': int(np.random.randint(1, 1024)),
            'protocol': 'TCP',
            'packet_size': 60,
            'ttl': 64,
            'flags': 'S',
            'flow_duration': round(np.random.uniform(0.001, 0.01), 4),
            'packet_count': 1,
            'byte_count': 60,
        })
    elif attack_type == 'Brute Force':
        base.update({
            'src_port': int(np.random.randint(1024, 65535)),
            'dst_port': random.choice([22, 21, 3389]),
            'protocol': 'SSH',
            'packet_size': int(np.clip(np.random.normal(200, 50), 64, 500)),
            'ttl': 64,
            'flags': 'PA',
            'flow_duration': round(np.random.uniform(0.1, 1.0), 4),
            'packet_count': int(np.random.randint(50, 500)),
            'byte_count': int(np.random.randint(5000, 50000)),
        })
    elif attack_type == 'SYN Flood':
        base.update({
            'src_ip': f"{np.random.randint(1,255)}.{np.random.randint(1,255)}.{np.random.randint(1,255)}.{np.random.randint(1,255)}",
            'src_port': int(np.random.randint(1024, 65535)),
            'dst_port': 80,
            'protocol': 'TCP',
            'packet_size': 60,
            'ttl': int(np.random.choice([32, 64, 128, 255])),
            'flags': 'S',
            'flow_duration': round(np.random.uniform(0.0001, 0.001), 4),
            'packet_count': int(np.random.randint(2000, 20000)),
            'byte_count': int(np.random.randint(120000, 1200000)),
        })
    elif attack_type == 'DNS Amplification':
        base.update({
            'src_port': 53,
            'dst_port': int(np.random.randint(1024, 65535)),
            'protocol': 'DNS',
            'packet_size': int(np.clip(np.random.normal(3000, 500), 1500, 4096)),
            'ttl': 128,
            'flags': '',
            'flow_duration': round(np.random.uniform(0.01, 0.5), 4),
            'packet_count': int(np.random.randint(100, 2000)),
            'byte_count': int(np.random.randint(300000, 3000000)),
        })

    return base


# =============================================================================
# CLI Entry Point
# =============================================================================
if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='Network Traffic Capture Module')
    subparsers = parser.add_subparsers(dest='command')

    # Live capture
    cap_parser = subparsers.add_parser('capture', help='Capture live traffic')
    cap_parser.add_argument('-i', '--interface', help='Network interface')
    cap_parser.add_argument('-d', '--duration', type=int, default=60, help='Capture duration (seconds)')
    cap_parser.add_argument('-c', '--count', type=int, help='Max packet count')
    cap_parser.add_argument('-f', '--filter', help='BPF filter string')
    cap_parser.add_argument('-o', '--output', help='Output .pcap filename')

    # Parse pcap
    parse_parser = subparsers.add_parser('parse', help='Parse .pcap to CSV')
    parse_parser.add_argument('input', help='Input .pcap file')
    parse_parser.add_argument('-o', '--output', help='Output CSV path')

    # Generate sample data
    gen_parser = subparsers.add_parser('generate', help='Generate sample traffic data')
    gen_parser.add_argument('-n', '--num-records', type=int, default=5000, help='Number of records')
    gen_parser.add_argument('-a', '--attack-ratio', type=float, default=0.15, help='Attack traffic ratio')
    gen_parser.add_argument('-o', '--output', help='Output CSV path')

    args = parser.parse_args()

    if args.command == 'capture':
        iface = args.interface or get_default_capture_interface()
        if iface:
            logger.info('Using capture interface: %s', iface)
        capturer = PacketCapture(interface=iface)
        capturer.capture_live(duration=args.duration, packet_count=args.count, bpf_filter=args.filter)
        capturer.save_pcap(filename=args.output)
        capturer.packets_to_csv()

    elif args.command == 'parse':
        capturer = PacketCapture()
        capturer.load_pcap(args.input)
        capturer.packets_to_csv(output_path=args.output)

    elif args.command == 'generate':
        generate_sample_data(
            num_records=args.num_records,
            attack_ratio=args.attack_ratio,
            output_path=args.output,
        )

    else:
        parser.print_help()
