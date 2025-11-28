# Network Intrusion Detection System (IDS)

## Project Overview
A complete web application for detecting network intrusions using Machine Learning. Built for B.Tech Computer Networks project.

## Key Features
- ML-based attack classification (Normal, DoS, ARP Spoof, Port Scan)
- Simulated packet capture and file upload (CSV/PCAP)
- Interactive dashboard with real-time statistics
- Visualization charts (Chart.js)
- CSV export and reporting

## Tech Stack
- **Backend**: Python 3.11, Flask, scikit-learn, Scapy
- **Frontend**: HTML5, Bootstrap 5, Chart.js
- **ML Model**: Random Forest Classifier

## Project Structure
```
├── app.py                 # Main Flask application
├── backend/
│   ├── model.py          # ML model (RandomForest)
│   ├── features.py       # Feature extraction
│   └── capture.py        # Packet simulation
├── templates/            # HTML templates (Jinja2)
├── static/
│   ├── css/style.css    # Custom styles
│   └── js/main.js       # Frontend JavaScript
```

## Running the App
The app runs on port 5000 with Flask development server.

## Login Credentials
- admin / admin123
- teacher / demo2024

## API Endpoints
- `/api/stats` - Get statistics
- `/api/alerts` - Get alerts
- `/api/simulate` - Generate traffic
- `/api/upload` - Upload files
- `/api/export/csv` - Export data

## Recent Changes
- Initial project setup with full IDS functionality
- Machine learning model with RandomForest classifier
- Complete frontend with dashboard, analysis, visualizations, reports, and help pages
