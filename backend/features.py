"""
Feature Extraction Module for Network IDS
This module handles extracting meaningful features from network packets
for use in machine learning classification.
"""

import pandas as pd
import numpy as np
from datetime import datetime
from collections import defaultdict


def extract_packet_features(packet_data):
    """
    Extract features from a single packet.
    
    Args:
        packet_data: dict containing raw packet information
        
    Returns:
        dict with extracted features for ML model
    """
    features = {
        'timestamp': packet_data.get('timestamp', datetime.now().isoformat()),
        'src_ip': packet_data.get('src_ip', '0.0.0.0'),
        'dst_ip': packet_data.get('dst_ip', '0.0.0.0'),
        'src_port': int(packet_data.get('src_port', 0)),
        'dst_port': int(packet_data.get('dst_port', 0)),
        'protocol': int(packet_data.get('protocol', 0)),
        'packet_length': int(packet_data.get('packet_length', 0)),
        'tcp_flags': int(packet_data.get('tcp_flags', 0)),
        'packets_per_second': float(packet_data.get('packets_per_second', 1)),
        'bytes_per_second': float(packet_data.get('bytes_per_second', 100)),
        'unique_dst_ports': int(packet_data.get('unique_dst_ports', 1)),
        'connection_count': int(packet_data.get('connection_count', 1)),
        'avg_packet_size': float(packet_data.get('avg_packet_size', 100))
    }
    
    return features


class FlowAnalyzer:
    """
    Analyzes network flows to extract time-based and aggregate features.
    Tracks connections and computes statistics useful for attack detection.
    """
    
    def __init__(self, time_window=60):
        self.time_window = time_window
        self.flows = defaultdict(list)
        self.src_stats = defaultdict(lambda: {
            'packet_count': 0,
            'byte_count': 0,
            'dst_ports': set(),
            'connections': 0,
            'first_seen': None,
            'last_seen': None
        })
    
    def add_packet(self, packet):
        """Add a packet to the flow analyzer and update statistics."""
        src_ip = packet.get('src_ip', '0.0.0.0')
        timestamp = packet.get('timestamp', datetime.now())
        
        if isinstance(timestamp, str):
            try:
                timestamp = datetime.fromisoformat(timestamp)
            except:
                timestamp = datetime.now()
        
        stats = self.src_stats[src_ip]
        stats['packet_count'] += 1
        stats['byte_count'] += packet.get('packet_length', 0)
        stats['dst_ports'].add(packet.get('dst_port', 0))
        stats['connections'] += 1
        
        if stats['first_seen'] is None:
            stats['first_seen'] = timestamp
        stats['last_seen'] = timestamp
        
        flow_key = (src_ip, packet.get('dst_ip', '0.0.0.0'))
        self.flows[flow_key].append(packet)
    
    def get_enhanced_features(self, packet):
        """
        Get enhanced features for a packet including flow-based statistics.
        """
        src_ip = packet.get('src_ip', '0.0.0.0')
        stats = self.src_stats[src_ip]
        
        time_diff = 1.0
        if stats['first_seen'] and stats['last_seen']:
            td = (stats['last_seen'] - stats['first_seen']).total_seconds()
            if td > 0:
                time_diff = td
        
        features = extract_packet_features(packet)
        features.update({
            'packets_per_second': stats['packet_count'] / max(time_diff, 1),
            'bytes_per_second': stats['byte_count'] / max(time_diff, 1),
            'unique_dst_ports': len(stats['dst_ports']),
            'connection_count': stats['connections'],
            'avg_packet_size': stats['byte_count'] / max(stats['packet_count'], 1)
        })
        
        return features
    
    def reset(self):
        """Reset all flow statistics."""
        self.flows.clear()
        self.src_stats.clear()


def parse_csv_file(file_content, has_header=True):
    """
    Parse a CSV file containing network traffic data.
    
    Expected columns: timestamp, src_ip, dst_ip, src_port, dst_port, 
                     protocol, packet_length, flags
    """
    try:
        lines = file_content.strip().split('\n')
        
        if has_header:
            header = lines[0].lower().replace(' ', '_').split(',')
            data_lines = lines[1:]
        else:
            header = ['timestamp', 'src_ip', 'dst_ip', 'src_port', 'dst_port',
                     'protocol', 'packet_length', 'flags']
            data_lines = lines
        
        packets = []
        for line in data_lines:
            if not line.strip():
                continue
            
            values = line.split(',')
            packet = {}
            
            for i, col in enumerate(header):
                if i < len(values):
                    value = values[i].strip()
                    
                    if col in ['src_port', 'dst_port', 'protocol', 'packet_length', 'flags', 'tcp_flags']:
                        try:
                            packet[col] = int(value)
                        except:
                            packet[col] = 0
                    else:
                        packet[col] = value
            
            if 'flags' in packet and 'tcp_flags' not in packet:
                packet['tcp_flags'] = packet['flags']
            
            packets.append(packet)
        
        return packets
        
    except Exception as e:
        print(f"Error parsing CSV: {e}")
        return []


def parse_pcap_data(pcap_bytes):
    """
    Parse PCAP file data and extract packet information.
    Uses scapy for parsing if available.
    """
    try:
        from scapy.all import rdpcap, IP, TCP, UDP, ICMP, ARP
        from io import BytesIO
        import tempfile
        import os
        
        with tempfile.NamedTemporaryFile(delete=False, suffix='.pcap') as tmp:
            tmp.write(pcap_bytes)
            tmp_path = tmp.name
        
        try:
            packets = rdpcap(tmp_path)
            
            parsed_packets = []
            for pkt in packets:
                packet_data = {
                    'timestamp': datetime.fromtimestamp(float(pkt.time)).isoformat(),
                    'packet_length': len(pkt),
                    'protocol': 0,
                    'src_ip': '0.0.0.0',
                    'dst_ip': '0.0.0.0',
                    'src_port': 0,
                    'dst_port': 0,
                    'tcp_flags': 0
                }
                
                if IP in pkt:
                    packet_data['src_ip'] = pkt[IP].src
                    packet_data['dst_ip'] = pkt[IP].dst
                    packet_data['protocol'] = pkt[IP].proto
                    
                    if TCP in pkt:
                        packet_data['src_port'] = pkt[TCP].sport
                        packet_data['dst_port'] = pkt[TCP].dport
                        packet_data['tcp_flags'] = int(pkt[TCP].flags)
                    elif UDP in pkt:
                        packet_data['src_port'] = pkt[UDP].sport
                        packet_data['dst_port'] = pkt[UDP].dport
                
                elif ARP in pkt:
                    packet_data['protocol'] = 0
                    packet_data['src_ip'] = pkt[ARP].psrc
                    packet_data['dst_ip'] = pkt[ARP].pdst
                
                parsed_packets.append(packet_data)
            
            return parsed_packets
            
        finally:
            os.unlink(tmp_path)
            
    except Exception as e:
        print(f"Error parsing PCAP: {e}")
        return []


flow_analyzer = FlowAnalyzer()
