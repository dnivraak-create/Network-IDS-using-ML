# Network Intrusion Detection System (IDS) using Machine Learning

A complete web application for detecting network intrusions and classifying attacks using machine learning. Built as a B.Tech Computer Networks project.

## Project Overview

This application monitors network traffic and uses a **Random Forest classifier** to detect and classify network attacks into four categories:
- **Normal** - Regular network traffic
- **DoS (Denial of Service)** - Flood attacks that overwhelm systems
- **ARP Spoofing** - Attacks that forge ARP messages
- **Port Scanning** - Reconnaissance attacks probing for open ports

## Features

### Core Features
- Real-time packet simulation and analysis
- PCAP/CSV file upload and parsing
- Machine Learning-based attack classification
- Interactive dashboard with KPI metrics
- Visual attack distribution charts
- Alert generation and logging

### Analysis Modes
1. **Live/Simulated Capture**: Generate synthetic network traffic with configurable attack ratios
2. **File Upload**: Upload PCAP or CSV files for batch analysis

### Visualizations
- Pie charts for attack distribution
- Bar charts for attack counts
- Time-series graphs for traffic patterns
- Top talkers and attackers analysis
- Protocol distribution charts

### Reports & Export
- Model performance metrics (Accuracy, Precision, Recall, F1-Score)
- Confusion matrix visualization
- CSV export functionality
- Print-friendly reports

## Technology Stack

### Backend
- **Python 3.11** - Programming language
- **Flask** - Web framework
- **Scapy** - Packet manipulation and PCAP parsing
- **scikit-learn** - Machine learning (Random Forest)
- **pandas/numpy** - Data processing

### Frontend
- **HTML5/CSS3** - Structure and styling
- **Bootstrap 5** - UI framework
- **JavaScript** - Client-side interactivity
- **Chart.js** - Data visualization
- **Bootstrap Icons** - Icon library

### Machine Learning
- **Algorithm**: Random Forest Classifier
- **Classes**: 4 (Normal, DoS, ARP Spoof, Port Scan)
- **Features**: 10 network traffic features
- **Training**: Synthetic dataset (2000 samples)

## Project Structure

```
├── app.py                 # Main Flask application
├── backend/
│   ├── __init__.py
│   ├── model.py          # ML model training and prediction
│   ├── features.py       # Feature extraction pipeline
│   └── capture.py        # Packet capture/simulation
├── templates/
│   ├── base.html         # Base template
│   ├── login.html        # Login page
│   ├── dashboard.html    # Main dashboard
│   ├── analysis.html     # Analysis page
│   ├── visualizations.html
│   ├── reports.html
│   └── help.html         # Documentation
├── static/
│   ├── css/
│   │   └── style.css     # Custom styles
│   └── js/
│       └── main.js       # Frontend JavaScript
└── README.md
```

## Installation & Setup

### Prerequisites
- Python 3.8 or higher
- pip package manager

### Steps

1. **Clone or download the project**

2. **Install dependencies**
   ```bash
   pip install flask scikit-learn pandas numpy scapy
   ```

3. **Run the application**
   ```bash
   python app.py
   ```

4. **Open in browser**
   Navigate to `http://localhost:5000`

## Usage Guide

### Login
Use the following credentials:
- **Admin**: `admin` / `admin123`
- **Teacher**: `teacher` / `demo2024`

### Dashboard
- View KPI cards showing total packets, alerts, and attack distribution
- See recent alerts table with color-coded threat levels
- Use quick actions for simulation or navigation

### Analysis
1. **Simulated Capture**:
   - Adjust packet count (10-200)
   - Set attack probability (0-100%)
   - Click "Start Simulation"

2. **File Upload**:
   - Drag & drop or click to upload CSV/PCAP
   - Click "Analyze File"

### Visualizations
- Attack distribution pie chart
- Traffic timeline graph
- Top talkers by packet count
- Top attackers by alert count

### Reports
- View ML model performance metrics
- Export analysis results as CSV
- Print or copy report summaries

### Help
- Learn about IDS concepts
- Understand attack types
- Follow demo steps for viva

## Demo Flow (For Viva)

1. **Login** → Use admin credentials
2. **Dashboard** → Show empty initial state
3. **Analysis** → Start simulation or upload file
4. **View Results** → See packets analyzed and alerts
5. **Dashboard** → Show updated statistics
6. **Visualizations** → Display charts and graphs
7. **Reports** → Show model metrics and export option
8. **Help** → Explain theory to examiner

## ML Model Details

### Features Used
| Feature | Description |
|---------|-------------|
| src_port | Source port number |
| dst_port | Destination port number |
| protocol | Protocol type (TCP/UDP/ICMP/ARP) |
| packet_length | Size of packet in bytes |
| tcp_flags | TCP flags (SYN, ACK, FIN, etc.) |
| packets_per_second | Traffic rate from source |
| bytes_per_second | Bandwidth usage |
| unique_dst_ports | Number of different ports accessed |
| connection_count | Active connection count |
| avg_packet_size | Mean packet size |

### Attack Patterns
- **DoS**: High packets/second, small packets, repeated connections
- **ARP Spoof**: ARP protocol, no ports, small fixed-size packets
- **Port Scan**: Many unique destination ports, SYN flags, rapid connections

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/stats` | GET | Get analysis statistics |
| `/api/alerts` | GET | Get recent alerts |
| `/api/predict` | POST | Predict single packet |
| `/api/simulate` | POST | Generate and analyze traffic |
| `/api/upload` | POST | Upload and analyze file |
| `/api/capture/start` | POST | Start live capture |
| `/api/capture/stop` | POST | Stop capture and analyze |
| `/api/model/metrics` | GET | Get ML model metrics |
| `/api/export/csv` | GET | Export results as CSV |

## Sample CSV Format

```csv
timestamp,src_ip,dst_ip,src_port,dst_port,protocol,packet_length,flags
2024-01-15 10:30:00,192.168.1.100,10.0.0.1,54321,80,6,1200,16
2024-01-15 10:30:01,203.0.113.50,10.0.0.1,12345,80,6,64,2
```

## Future Improvements

- Deep learning models (LSTM, CNN)
- Real-time WebSocket streaming
- More attack types (SQL Injection, Brute Force)
- Integration with actual network interfaces
- Database storage (SQLite/PostgreSQL)
- User management and roles
- Email/SMS alerts
- Custom model training interface

## Credits

**Project**: Network Intrusion Detection System using Machine Learning  
**Course**: Computer Networks  
**Program**: B.Tech CSE (AIML) - 5th Semester

## License

This project is created for educational purposes.
