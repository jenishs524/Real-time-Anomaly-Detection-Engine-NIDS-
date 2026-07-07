#!/usr/bin/env python3
"""
Live dashboard for NIDS alerts.
"""
from flask import Flask, render_template
from flask_socketio import SocketIO, emit

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret!'
socketio = SocketIO(app, cors_allowed_origins="*")

alerts = []

@app.route('/')
def index():
    return render_template('dashboard.html')

@socketio.on('connect')
def handle_connect():
    print('Client connected')
    # Send last 10 alerts to the new client
    for alert in alerts[-10:]:
        emit('alert', alert)

@socketio.on('alert')
def handle_alert(data):
    alerts.append(data)
    if len(alerts) > 100:
        alerts.pop(0)
    emit('alert', data, broadcast=True)

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5000, debug=True)