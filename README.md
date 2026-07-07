Project 02 – Real‑time Anomaly Detection Engine (NIDS)

Description
Captures live network traffic, extracts statistical features per time window, and uses Isolation Forest (unsupervised ML) to detect anomalies in real time. Alerts are pushed to a live WebSocket dashboard.


1. Navigate to the project folder.

2. Create a virtual environment (recommended):
bash

python3 -m venv venv
source venv/bin/activate   # On Windows: venv\Scripts\activate

    Install dependencies – each project has its own requirements.txt or lists the required packages.

    Run the main script as described in the project’s section.

    Note: Some projects require system tools (e.g., nmap, subfinder, httpx, zeek). Installation instructions are provided per project.

Core Technologies

    Scapy, scikit‑learn, Flask, SocketIO, Eventlet

Features

    Packet capture with Scapy (promiscuous mode)

    Feature aggregation (packet counts, sizes, protocol ratios, inter‑arrival times)

    Isolation Forest training on benign baseline

    Real‑time anomaly scoring and alerting

    Live dashboard with alert history

Installation & Setup
bash

pip install scapy scikit-learn flask flask-socketio eventlet numpy

System Requirement: Root privileges for packet sniffing.


Usage

    Start the dashboard (Terminal 1):
    bash

python dashboard.py

(listens on port 5000)

Start the NIDS engine (Terminal 2, with sudo):
bash

sudo python nids.py

    (change INTERFACE variable in nids.py if needed, e.g., wlan0)

Testing

    Generate normal traffic (browse, ping).

    After ~100 seconds (training), launch a port scan:
    bash

nmap -sS xxx.xxx.x.x (IP)

Alerts will appear on the dashboard (http://127.0.0.1:5000).
