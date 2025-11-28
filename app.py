"""
Network Intrusion Detection System (IDS) - Main Application
Flask web application that provides:
- Dashboard for monitoring network traffic
- ML-based attack detection (DoS, ARP Spoof, Port Scan)
- File upload for PCAP/CSV analysis
- Real-time simulated packet capture
- Visualizations and reporting
"""

import os
import json
from datetime import datetime
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_file
import pandas as pd
import io
import csv

from backend.model import ids_model, ATTACK_LABELS
from backend.features import extract_packet_features, parse_csv_file, parse_pcap_data, flow_analyzer
from backend.capture import packet_simulator

app = Flask(__name__)
app.secret_key = os.environ.get('SESSION_SECRET', 'ids-secret-key-2024')

analysis_history = []
alerts_log = []
capture_status = {'is_running': False, 'packets_captured': 0}

ADMIN_CREDENTIALS = {
    'admin': 'admin123',
    'teacher': 'demo2024'
}


@app.before_request
def initialize_model():
    """Initialize the ML model on first request."""
    if not ids_model.is_trained:
        print("Training IDS model...")
        ids_model.train()
        print("Model training complete!")


@app.route('/')
def index():
    """Redirect to login or dashboard."""
    if session.get('logged_in'):
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Handle user login."""
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        
        if username in ADMIN_CREDENTIALS and ADMIN_CREDENTIALS[username] == password:
            session['logged_in'] = True
            session['username'] = username
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html', error='Invalid credentials')
    
    return render_template('login.html')


@app.route('/logout')
def logout():
    """Handle user logout."""
    session.clear()
    return redirect(url_for('login'))


@app.route('/dashboard')
def dashboard():
    """Main dashboard page."""
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    
    return render_template('dashboard.html', username=session.get('username', 'User'))


@app.route('/analysis')
def analysis():
    """Analysis page for file upload and live capture."""
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    
    return render_template('analysis.html')


@app.route('/visualizations')
def visualizations():
    """Visualizations page with charts and graphs."""
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    
    return render_template('visualizations.html')


@app.route('/reports')
def reports():
    """Reports and export page."""
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    
    return render_template('reports.html')


@app.route('/help')
def help_page():
    """Help and documentation page."""
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    
    return render_template('help.html')


@app.route('/api/stats')
def get_stats():
    """Get current analysis statistics."""
    total_packets = len(analysis_history)
    total_alerts = sum(1 for p in analysis_history if p.get('prediction', {}).get('label') != 'Normal')
    
    attack_counts = {'Normal': 0, 'DoS': 0, 'ARP Spoof': 0, 'Port Scan': 0}
    for p in analysis_history:
        label = p.get('prediction', {}).get('label', 'Normal')
        if label in attack_counts:
            attack_counts[label] += 1
    
    normal_pct = (attack_counts['Normal'] / total_packets * 100) if total_packets > 0 else 0
    malicious_pct = 100 - normal_pct
    
    return jsonify({
        'total_packets': total_packets,
        'total_alerts': total_alerts,
        'normal_percentage': round(normal_pct, 1),
        'malicious_percentage': round(malicious_pct, 1),
        'attack_counts': attack_counts
    })


@app.route('/api/alerts')
def get_alerts():
    """Get recent alerts."""
    limit = request.args.get('limit', 50, type=int)
    recent_alerts = sorted(alerts_log, key=lambda x: x.get('timestamp', ''), reverse=True)[:limit]
    return jsonify(recent_alerts)


@app.route('/api/history')
def get_history():
    """Get analysis history."""
    limit = request.args.get('limit', 100, type=int)
    return jsonify(analysis_history[-limit:])


@app.route('/api/predict', methods=['POST'])
def predict():
    """Predict attack type for given features."""
    data = request.json
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    features = extract_packet_features(data)
    prediction = ids_model.predict(features)
    
    result = {
        'timestamp': datetime.now().isoformat(),
        'features': features,
        'prediction': prediction
    }
    
    analysis_history.append(result)
    
    if prediction['label'] != 'Normal':
        alerts_log.append({
            'timestamp': features['timestamp'],
            'src_ip': features['src_ip'],
            'dst_ip': features['dst_ip'],
            'protocol': features['protocol'],
            'attack_type': prediction['label'],
            'confidence': prediction['confidence'],
            'status': 'Suspicious'
        })
    
    return jsonify(result)


@app.route('/api/analyze/batch', methods=['POST'])
def analyze_batch():
    """Analyze a batch of packets."""
    global analysis_history, alerts_log
    
    data = request.json
    packets = data.get('packets', [])
    
    if not packets:
        return jsonify({'error': 'No packets provided'}), 400
    
    results = []
    new_alerts = []
    
    flow_analyzer.reset()
    
    for packet in packets:
        flow_analyzer.add_packet(packet)
        features = flow_analyzer.get_enhanced_features(packet)
        prediction = ids_model.predict(features)
        
        result = {
            'timestamp': features['timestamp'],
            'src_ip': features['src_ip'],
            'dst_ip': features['dst_ip'],
            'protocol': features['protocol'],
            'packet_length': features['packet_length'],
            'prediction': prediction
        }
        results.append(result)
        analysis_history.append(result)
        
        if prediction['label'] != 'Normal':
            alert = {
                'timestamp': features['timestamp'],
                'src_ip': features['src_ip'],
                'dst_ip': features['dst_ip'],
                'protocol': features['protocol'],
                'attack_type': prediction['label'],
                'confidence': prediction['confidence'],
                'status': 'Suspicious'
            }
            new_alerts.append(alert)
            alerts_log.append(alert)
    
    attack_counts = {'Normal': 0, 'DoS': 0, 'ARP Spoof': 0, 'Port Scan': 0}
    for r in results:
        label = r['prediction']['label']
        if label in attack_counts:
            attack_counts[label] += 1
    
    return jsonify({
        'total_analyzed': len(results),
        'attack_counts': attack_counts,
        'new_alerts': len(new_alerts),
        'results': results[-50:]
    })


@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Handle file upload (CSV or PCAP)."""
    global analysis_history, alerts_log
    
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    filename = file.filename.lower()
    
    try:
        if filename.endswith('.csv'):
            content = file.read().decode('utf-8')
            packets = parse_csv_file(content)
        elif filename.endswith('.pcap') or filename.endswith('.pcapng'):
            content = file.read()
            packets = parse_pcap_data(content)
        else:
            return jsonify({'error': 'Unsupported file format. Use CSV or PCAP files.'}), 400
        
        if not packets:
            return jsonify({'error': 'No valid packets found in file'}), 400
        
        results = []
        new_alerts = []
        
        flow_analyzer.reset()
        
        for packet in packets:
            flow_analyzer.add_packet(packet)
            features = flow_analyzer.get_enhanced_features(packet)
            prediction = ids_model.predict(features)
            
            result = {
                'timestamp': features['timestamp'],
                'src_ip': features['src_ip'],
                'dst_ip': features['dst_ip'],
                'protocol': features['protocol'],
                'packet_length': features['packet_length'],
                'prediction': prediction
            }
            results.append(result)
            analysis_history.append(result)
            
            if prediction['label'] != 'Normal':
                alert = {
                    'timestamp': features['timestamp'],
                    'src_ip': features['src_ip'],
                    'dst_ip': features['dst_ip'],
                    'protocol': features['protocol'],
                    'attack_type': prediction['label'],
                    'confidence': prediction['confidence'],
                    'status': 'Suspicious'
                }
                new_alerts.append(alert)
                alerts_log.append(alert)
        
        attack_counts = {'Normal': 0, 'DoS': 0, 'ARP Spoof': 0, 'Port Scan': 0}
        for r in results:
            label = r['prediction']['label']
            if label in attack_counts:
                attack_counts[label] += 1
        
        return jsonify({
            'success': True,
            'filename': file.filename,
            'total_packets': len(packets),
            'total_analyzed': len(results),
            'attack_counts': attack_counts,
            'new_alerts': len(new_alerts),
            'results': results[-50:]
        })
        
    except Exception as e:
        return jsonify({'error': f'Error processing file: {str(e)}'}), 500


@app.route('/api/capture/start', methods=['POST'])
def start_capture():
    """Start simulated packet capture."""
    global capture_status
    
    data = request.json or {}
    count = data.get('count', 50)
    attack_ratio = data.get('attack_ratio', 0.3)
    
    if packet_simulator.is_running:
        return jsonify({'error': 'Capture already running'}), 400
    
    packet_simulator.attack_probability = attack_ratio
    packet_simulator.start_capture(interval=0.3, max_packets=count)
    
    capture_status = {'is_running': True, 'packets_captured': 0}
    
    return jsonify({
        'success': True,
        'message': f'Started capturing up to {count} packets'
    })


@app.route('/api/capture/stop', methods=['POST'])
def stop_capture():
    """Stop simulated packet capture and analyze results."""
    global analysis_history, alerts_log, capture_status
    
    packets = packet_simulator.stop_capture()
    capture_status = {'is_running': False, 'packets_captured': len(packets)}
    
    if not packets:
        return jsonify({
            'success': True,
            'message': 'Capture stopped',
            'total_packets': 0
        })
    
    results = []
    new_alerts = []
    
    flow_analyzer.reset()
    
    for packet in packets:
        flow_analyzer.add_packet(packet)
        features = flow_analyzer.get_enhanced_features(packet)
        prediction = ids_model.predict(features)
        
        result = {
            'timestamp': features['timestamp'],
            'src_ip': features['src_ip'],
            'dst_ip': features['dst_ip'],
            'protocol': features['protocol'],
            'packet_length': features['packet_length'],
            'prediction': prediction
        }
        results.append(result)
        analysis_history.append(result)
        
        if prediction['label'] != 'Normal':
            alert = {
                'timestamp': features['timestamp'],
                'src_ip': features['src_ip'],
                'dst_ip': features['dst_ip'],
                'protocol': features['protocol'],
                'attack_type': prediction['label'],
                'confidence': prediction['confidence'],
                'status': 'Suspicious'
            }
            new_alerts.append(alert)
            alerts_log.append(alert)
    
    attack_counts = {'Normal': 0, 'DoS': 0, 'ARP Spoof': 0, 'Port Scan': 0}
    for r in results:
        label = r['prediction']['label']
        if label in attack_counts:
            attack_counts[label] += 1
    
    return jsonify({
        'success': True,
        'total_packets': len(packets),
        'attack_counts': attack_counts,
        'new_alerts': len(new_alerts),
        'results': results
    })


@app.route('/api/capture/status')
def capture_status_endpoint():
    """Get current capture status."""
    return jsonify({
        'is_running': packet_simulator.is_running,
        'packets_captured': len(packet_simulator.packets)
    })


@app.route('/api/simulate', methods=['POST'])
def simulate_traffic():
    """Generate simulated traffic instantly."""
    global analysis_history, alerts_log
    
    data = request.json or {}
    count = data.get('count', 50)
    attack_ratio = data.get('attack_ratio', 0.3)
    
    packets = packet_simulator.generate_batch(count, attack_ratio)
    
    results = []
    new_alerts = []
    
    flow_analyzer.reset()
    
    for packet in packets:
        flow_analyzer.add_packet(packet)
        features = flow_analyzer.get_enhanced_features(packet)
        prediction = ids_model.predict(features)
        
        result = {
            'timestamp': features['timestamp'],
            'src_ip': features['src_ip'],
            'dst_ip': features['dst_ip'],
            'protocol': features['protocol'],
            'packet_length': features['packet_length'],
            'prediction': prediction
        }
        results.append(result)
        analysis_history.append(result)
        
        if prediction['label'] != 'Normal':
            alert = {
                'timestamp': features['timestamp'],
                'src_ip': features['src_ip'],
                'dst_ip': features['dst_ip'],
                'protocol': features['protocol'],
                'attack_type': prediction['label'],
                'confidence': prediction['confidence'],
                'status': 'Suspicious'
            }
            new_alerts.append(alert)
            alerts_log.append(alert)
    
    attack_counts = {'Normal': 0, 'DoS': 0, 'ARP Spoof': 0, 'Port Scan': 0}
    for r in results:
        label = r['prediction']['label']
        if label in attack_counts:
            attack_counts[label] += 1
    
    return jsonify({
        'success': True,
        'total_packets': len(packets),
        'attack_counts': attack_counts,
        'new_alerts': len(new_alerts),
        'results': results
    })


@app.route('/api/model/metrics')
def get_model_metrics():
    """Get ML model performance metrics."""
    metrics = ids_model.get_metrics()
    return jsonify(metrics)


@app.route('/api/model/retrain', methods=['POST'])
def retrain_model():
    """Retrain the ML model."""
    metrics = ids_model.train()
    return jsonify({
        'success': True,
        'message': 'Model retrained successfully',
        'metrics': metrics
    })


@app.route('/api/export/csv')
def export_csv():
    """Export analysis results as CSV."""
    if not analysis_history:
        return jsonify({'error': 'No data to export'}), 400
    
    output = io.StringIO()
    writer = csv.writer(output)
    
    writer.writerow([
        'Timestamp', 'Source IP', 'Destination IP', 'Protocol',
        'Packet Length', 'Attack Type', 'Confidence', 'Status'
    ])
    
    for record in analysis_history:
        pred = record.get('prediction', {})
        writer.writerow([
            record.get('timestamp', ''),
            record.get('src_ip', ''),
            record.get('dst_ip', ''),
            record.get('protocol', ''),
            record.get('packet_length', ''),
            pred.get('label', 'Unknown'),
            pred.get('confidence', 0),
            'Suspicious' if pred.get('label', 'Normal') != 'Normal' else 'Normal'
        ])
    
    output.seek(0)
    
    return send_file(
        io.BytesIO(output.getvalue().encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name=f'ids_analysis_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
    )


@app.route('/api/clear', methods=['POST'])
def clear_data():
    """Clear all analysis history and alerts."""
    global analysis_history, alerts_log
    analysis_history = []
    alerts_log = []
    flow_analyzer.reset()
    
    return jsonify({
        'success': True,
        'message': 'All data cleared'
    })


@app.route('/api/top-talkers')
def get_top_talkers():
    """Get top IP addresses by packet count."""
    ip_counts = {}
    ip_attacks = {}
    
    for record in analysis_history:
        src_ip = record.get('src_ip', 'Unknown')
        label = record.get('prediction', {}).get('label', 'Normal')
        
        ip_counts[src_ip] = ip_counts.get(src_ip, 0) + 1
        
        if label != 'Normal':
            ip_attacks[src_ip] = ip_attacks.get(src_ip, 0) + 1
    
    top_by_packets = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    top_by_attacks = sorted(ip_attacks.items(), key=lambda x: x[1], reverse=True)[:10]
    
    return jsonify({
        'top_by_packets': [{'ip': ip, 'count': count} for ip, count in top_by_packets],
        'top_by_attacks': [{'ip': ip, 'count': count} for ip, count in top_by_attacks]
    })


@app.route('/api/timeline')
def get_timeline():
    """Get attack timeline data for charts."""
    timeline = {}
    
    for record in analysis_history:
        timestamp = record.get('timestamp', '')
        if timestamp:
            try:
                dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                minute_key = dt.strftime('%H:%M')
                
                if minute_key not in timeline:
                    timeline[minute_key] = {'Normal': 0, 'DoS': 0, 'ARP Spoof': 0, 'Port Scan': 0}
                
                label = record.get('prediction', {}).get('label', 'Normal')
                if label in timeline[minute_key]:
                    timeline[minute_key][label] += 1
            except:
                pass
    
    sorted_times = sorted(timeline.keys())
    
    return jsonify({
        'labels': sorted_times,
        'data': {
            'Normal': [timeline[t]['Normal'] for t in sorted_times],
            'DoS': [timeline[t]['DoS'] for t in sorted_times],
            'ARP Spoof': [timeline[t]['ARP Spoof'] for t in sorted_times],
            'Port Scan': [timeline[t]['Port Scan'] for t in sorted_times]
        }
    })


if __name__ == '__main__':
    print("Initializing Network IDS...")
    ids_model.train()
    print("Model ready!")
    app.run(host='0.0.0.0', port=5000, debug=True)
