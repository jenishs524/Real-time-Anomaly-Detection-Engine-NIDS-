#!/usr/bin/env python3
"""
Project 02 – Real‑time Anomaly Detection Engine (NIDS)
Final debug version – sends a test alert after training.
"""

import time
import threading
import sys
import numpy as np
from collections import defaultdict

from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list
from sklearn.ensemble import IsolationForest
import socketio

# ---------- CONFIG ----------
INTERFACE = "wlan0"                     # change to your interface
WINDOW_SECONDS = 5
TRAIN_WINDOWS = 20
ALERT_THRESHOLD = 0.0                  # any negative score triggers
SIO_SERVER = "http://127.0.0.1:5000"

# ---------- SOCKETIO ----------
sio = socketio.Client()
try:
    sio.connect(SIO_SERVER)
    print("[*] Connected to dashboard.")
    # Test alert
    test_alert = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "src_ips": ["TEST"],
        "dst_ips": ["DASHBOARD"],
        "packet_count": 1,
        "anomaly_score": -999.0,
        "features": []
    }
    sio.emit('alert', test_alert)
    print("[*] Test alert sent – check the dashboard.")
except Exception as e:
    print(f"[!] Connection failed: {e}")
    sys.exit(1)

# ---------- STATE ----------
window_counter = 0
is_training = True
model = None
window_data = []
packet_count = 0

current_window = {
    "start_time": time.time(),
    "packets": [],
    "src_ips": defaultdict(int),
    "dst_ips": defaultdict(int),
    "proto_counts": defaultdict(int),
    "sizes": [],
    "interarrivals": []
}

# ---------- FEATURES ----------
def compute_features(w):
    total = len(w['sizes'])
    f = {}
    f['packet_count'] = total
    f['avg_size'] = np.mean(w['sizes']) if total else 0
    f['std_size'] = np.std(w['sizes']) if total else 0
    f['avg_interarrival'] = np.mean(w['interarrivals']) if w['interarrivals'] else 0
    f['std_interarrival'] = np.std(w['interarrivals']) if w['interarrivals'] else 0
    denom = total if total > 0 else 1
    f['tcp_ratio'] = w['proto_counts'].get(TCP, 0) / denom
    f['udp_ratio'] = w['proto_counts'].get(UDP, 0) / denom
    f['icmp_ratio'] = w['proto_counts'].get(ICMP, 0) / denom
    f['src_ip_count'] = len(w['src_ips'])
    f['dst_ip_count'] = len(w['dst_ips'])
    return list(f.values())

# ---------- WINDOW PROCESSING ----------
def process_window():
    global window_counter, is_training, model, window_data
    if not current_window['packets']:
        return

    feat = compute_features(current_window)
    window_data.append(feat)
    window_counter += 1

    if is_training and window_counter >= TRAIN_WINDOWS:
        X_train = np.array(window_data)
        model = IsolationForest(contamination=0.1, random_state=42)
        model.fit(X_train)
        is_training = False
        print(f"[*] Training complete on {TRAIN_WINDOWS} windows.")
        # Send a "training done" alert to confirm connection
        done_alert = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "src_ips": ["TRAIN"],
            "dst_ips": ["DONE"],
            "packet_count": 1,
            "anomaly_score": -999.0,
            "features": []
        }
        try:
            sio.emit('alert', done_alert)
            print("[*] Training-done alert sent.")
        except Exception as e:
            print(f"[!] Failed to send training-done alert: {e}")
        window_data = []

    elif not is_training:
        X_test = np.array([feat])
        score = model.decision_function(X_test)[0]
        print(f"DEBUG: score={score:.3f}")
        if score < ALERT_THRESHOLD:
            alert = {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "src_ips": list(current_window['src_ips'].keys())[:5],
                "dst_ips": list(current_window['dst_ips'].keys())[:5],
                "packet_count": len(current_window['packets']),
                "anomaly_score": float(score),
                "features": feat
            }
            try:
                sio.emit('alert', alert)
                print(f"[!] ALERT SENT: {alert['timestamp']} score={score:.3f}")
            except Exception as e:
                print(f"[!] Emit failed: {e}")

    # Reset window
    current_window.clear()
    current_window.update({
        "start_time": time.time(),
        "packets": [],
        "src_ips": defaultdict(int),
        "dst_ips": defaultdict(int),
        "proto_counts": defaultdict(int),
        "sizes": [],
        "interarrivals": []
    })

# ---------- PACKET CALLBACK ----------
def packet_callback(pkt):
    global packet_count
    packet_count += 1
    if packet_count % 100 == 0:
        print(f"[*] Captured {packet_count} packets")
    if not pkt.haslayer(IP):
        return
    ip = pkt[IP]
    current_window['packets'].append(pkt)
    current_window['src_ips'][ip.src] += 1
    current_window['dst_ips'][ip.dst] += 1
    if pkt.haslayer(TCP):
        proto = TCP
    elif pkt.haslayer(UDP):
        proto = UDP
    elif pkt.haslayer(ICMP):
        proto = ICMP
    else:
        proto = 'other'
    current_window['proto_counts'][proto] += 1
    current_window['sizes'].append(len(pkt))
    if len(current_window['packets']) > 1:
        prev_time = current_window['packets'][-2].time
        current_window['interarrivals'].append(pkt.time - prev_time)

# ---------- TIMER THREAD ----------
def check_window_timer():
    while True:
        now = time.time()
        elapsed = now - current_window['start_time']
        if elapsed >= WINDOW_SECONDS and current_window['packets']:
            process_window()
        time.sleep(0.5)

# ---------- MAIN ----------
if __name__ == "__main__":
    threading.Thread(target=check_window_timer, daemon=True).start()
    print(f"[*] Starting packet capture on {INTERFACE} (training for {TRAIN_WINDOWS} windows)...")
    print("[*] Press Ctrl+C to stop.")
    try:
        sniff(iface=INTERFACE, prn=packet_callback, store=False)
    except PermissionError:
        print("[!] Run with sudo.")
    except KeyboardInterrupt:
        print("\n[*] Stopped.")