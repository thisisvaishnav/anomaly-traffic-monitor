# 🛡️ Anomaly-Based Network Traffic Monitoring System

> **Minor Project** | BTP2CSE315 | IILM University, Greater Noida | 2025–26

A real-time network traffic monitoring system that detects anomalous activities — including **DoS**, **DDoS**, **Port Scan**, **Brute Force**, **SYN Flood**, and **DNS Amplification** attacks — using statistical analysis and K-Means clustering.

---

## 📋 Table of Contents

- [Features](#-features)
- [System Architecture](#-system-architecture)
- [Technology Stack](#-technology-stack)
- [Project Structure](#-project-structure)
- [Installation](#-installation)
- [Usage](#-usage)
- [API Endpoints](#-api-endpoints)
- [Detection Methods](#-detection-methods)
- [Testing](#-testing)
- [Screenshots](#-screenshots)

---

## ✨ Features

- **Live Packet Capture** — Intercept network traffic using Scapy/tcpdump
- **Data Preprocessing** — Clean, normalize, and extract flow-level features
- **Baseline Modeling** — Learn normal traffic behavior (μ ± σ)
- **Dual Detection Engine**:
  - Threshold-based anomaly detection (μ ± Nσ)
  - K-Means clustering for pattern-based detection
- **Alert System** — Generate, log, and manage anomaly alerts
- **React Dashboard** — Real-time visualization with charts and tables
- **Flask REST API** — Connect Python backend to React frontend
- **Evaluation Metrics** — Accuracy, Precision, Recall, F1-Score, FPR

---

## 🏗️ System Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│   Packet     │────▶│  Preprocess  │────▶│   Baseline   │
│   Capture    │     │  & Feature   │     │   Modeling   │
│  (Scapy)     │     │  Extraction  │     │  (μ, σ)      │
└──────────────┘     └──────────────┘     └──────┬───────┘
                                                  │
                                                  ▼
┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│    React     │◀────│   Flask      │◀────│   Anomaly    │
│  Dashboard   │     │   REST API   │     │  Detection   │
│  (Frontend)  │     │  (Backend)   │     │ (Threshold + │
└──────────────┘     └──────────────┘     │   K-Means)   │
                                          └──────┬───────┘
                                                  │
                                                  ▼
                                          ┌──────────────┐
                                          │   Alert &    │
                                          │   Logging    │
                                          │   Module     │
                                          └──────────────┘
```

---

## 🛠️ Technology Stack

### Backend (Python 3.10+)
| Library | Purpose |
|---------|---------|
| **Scapy** | Live packet capture and parsing |
| **Pandas / NumPy** | Data handling and statistics |
| **Scikit-learn** | K-Means clustering, evaluation metrics |
| **Matplotlib / Seaborn** | Traffic visualization (EDA) |
| **Flask** | REST API server |

### Frontend (React)
| Library | Purpose |
|---------|---------|
| **Vite + React** | App framework |
| **React Router** | Page navigation |
| **Recharts** | Interactive charts |
| **Lucide React** | Icons |
| **Framer Motion** | Animations |

---

## 📁 Project Structure

```
anomaly-traffic-monitor/
│
├── backend/                          # Python backend
│   ├── data/
│   │   ├── raw/                      # .pcap capture files
│   │   ├── processed/                # Cleaned CSV files
│   │   └── baseline/                 # Saved baseline statistics
│   │
│   ├── src/
│   │   ├── capture.py                # Packet capture module (Scapy)
│   │   ├── preprocess.py             # Data preprocessing & feature extraction
│   │   ├── baseline.py               # Baseline modeling (mean, std)
│   │   ├── detect.py                 # Anomaly detection engine
│   │   ├── alerts.py                 # Alert & logging system
│   │   └── api_server.py             # Flask REST API
│   │
│   ├── notebooks/
│   │   └── eda.py                    # Exploratory data analysis
│   │
│   ├── tests/
│   │   └── test_detect.py            # Unit tests
│   │
│   ├── logs/                         # Alert log files
│   └── requirements.txt              # Python dependencies
│
├── src/                              # React frontend
│   ├── components/
│   │   ├── Sidebar.jsx               # Navigation sidebar
│   │   └── TopBar.jsx                # Top navigation bar
│   │
│   ├── pages/
│   │   ├── Dashboard.jsx             # Main dashboard
│   │   ├── TrafficMonitor.jsx        # Live traffic view
│   │   ├── AnomalyDetection.jsx      # Detection results
│   │   ├── AlertsLogs.jsx            # Alert management
│   │   └── Settings.jsx              # Configuration
│   │
│   ├── data/
│   │   └── mockData.js               # Simulated data generators
│   │
│   ├── App.jsx                       # Root component
│   ├── main.jsx                      # Entry point
│   └── index.css                     # Global styles
│
├── index.html
├── package.json
└── README.md
```

---

## 🚀 Installation

### Prerequisites
- **Python 3.10+**
- **Node.js 18+**
- **pip** and **npm**

### Backend Setup

```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate   # macOS/Linux
# venv\Scripts\activate    # Windows

# Install dependencies
pip install -r requirements.txt
```

### Frontend Setup

```bash
# From project root
npm install
```

Development builds load **`.env.development`**, which sets `VITE_API_URL=http://localhost:5001` so the UI talks to the Flask API on port **5001** (macOS often uses port 5000 for AirPlay). Override locally with `.env.local` if needed.

---

## 📖 Usage

### 1. Generate Sample Data

```bash
cd backend
python src/capture.py generate -n 5000 -a 0.15
```

This generates 5000 synthetic traffic records (15% attack traffic) in `data/processed/sample_traffic.csv`.

### 2. Run EDA

```bash
python notebooks/eda.py
```

Generates visualization plots in `notebooks/plots/`.

### 3. Run Detection Pipeline

```bash
python src/detect.py data/processed/sample_traffic.csv -s 2.0 -k 4
```

Options:
- `-s 2.0` — Sigma multiplier for threshold detection
- `-k 4` — Number of K-Means clusters

### 4. Run Alert Demo

```bash
python src/alerts.py --demo
```

### 5. Start Backend API

```bash
python src/api_server.py --port 5001
```

(On macOS, prefer port **5001** if **5000** is taken by AirPlay / Control Center.)

**Live capture (Wi‑Fi default route), with `sudo`:** plain `sudo python` uses **system** Python, which usually does not have your `venv` packages (`numpy`, etc.). Use the venv interpreter’s full path (or the helper script):

```bash
# After creating venv and pip install -r requirements.txt (see Installation)
USE_LIVE_WIFI_CAPTURE=1 sudo -E ./venv/bin/python src/api_server.py --port 5001

# Or:
chmod +x run_api_live.sh
./run_api_live.sh --port 5001
```

### 6. Start Frontend Dashboard

```bash
# From project root
npm run dev
```

Dashboard runs at `http://localhost:5173/`

### 7. Run Tests

```bash
cd backend
python -m pytest tests/test_detect.py -v
```

---

## 🔌 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/status` | System status & uptime |
| GET | `/api/dashboard` | Dashboard overview data |
| GET | `/api/traffic` | Live traffic data |
| GET | `/api/anomaly` | Anomaly detection results |
| GET | `/api/alerts` | Alert history |
| POST | `/api/alerts/<id>/resolve` | Resolve an alert |
| GET | `/api/settings` | Get settings |
| POST | `/api/settings` | Update settings |
| GET | `/api/metrics` | Evaluation metrics |
| GET | `/api/baseline` | Baseline model details |

---

## 🔍 Detection Methods

### 1. Threshold-Based Detection

Computes baseline statistics (μ, σ) from normal traffic and flags any sample where feature values exceed **μ ± Nσ** (default N=2):

```
Anomaly if: |current_value - μ| > N × σ
```

### 2. K-Means Clustering

Groups traffic into K clusters (default K=4). The cluster with the highest anomaly ratio (or farthest from the centroid) is identified as the **anomaly cluster**. Any traffic assigned to this cluster is flagged.

### Combined Detection

A sample is flagged as **anomalous** if **either** method detects it. The combined anomaly score is:

```
score = 0.5 × (threshold_score / max) + 0.5 × (cluster_distance / max)
```

---

## 🧪 Testing

Run the full test suite:

```bash
cd backend
python -m pytest tests/test_detect.py -v
```

Tests cover:
- ✅ Sample data generation (correct shape, labels, attack types)
- ✅ Data preprocessing (cleaning, feature extraction, normalization)
- ✅ Baseline modeling (fitting, deviation check, save/load)
- ✅ Anomaly detection (threshold, clustering, combined, evaluation)
- ✅ Alert management (generation, cooldown, filtering, export)

---

## 📊 Evaluation Metrics

The system measures:
- **Accuracy** — Overall correct classifications
- **Precision** — True positives / (True positives + False positives)
- **Recall** — True positives / (True positives + False negatives)
- **F1-Score** — Harmonic mean of precision and recall
- **False Positive Rate** — False positives / (False positives + True negatives)

---

## 📄 License

This project is developed as a minor project (BTP2CSE315) at IILM University, Greater Noida for the academic year 2025–26.

---

## 🙏 Acknowledgments

- **CICIDS2017 Dataset** — Canadian Institute for Cybersecurity
- **KDD Cup Dataset** — UCI Machine Learning Repository
- **Scapy** — Packet manipulation library
- **Scikit-learn** — Machine learning toolkit
# anomaly-traffic-monitor
