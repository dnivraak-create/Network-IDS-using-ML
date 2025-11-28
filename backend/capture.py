"""
Packet Capture and Simulation Module for Network IDS
This module handles:
- Simulated packet generation for demo purposes
- Packet capture using Scapy (if permissions allow)
"""

import random
import time
from datetime import datetime, timedelta
import threading


class PacketSimulator:
    """
    Simulates network packet traffic for demonstration purposes.
    Generates a mix of normal traffic and attack patterns.
    """
    
    def __init__(self):
        self.is_running = False
        self.packets = []
        self.thread = None
        self.attack_probability = 0.3
        
        self.normal_ips = [
            '192.168.1.100', '192.168.1.101', '192.168.1.102',
            '10.0.0.50', '10.0.0.51', '172.16.0.10'
        ]
        self.server_ips = [
            '192.168.1.1', '10.0.0.1', '172.16.0.1',
            '8.8.8.8', '1.1.1.1'
        ]
        self.attacker_ips = [
            '203.0.113.50', '198.51.100.25', '192.0.2.100'
        ]
    
    def generate_normal_packet(self):
        """Generate a normal network packet."""
        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': random.choice(self.normal_ips),
            'dst_ip': random.choice(self.server_ips),
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice([80, 443, 22, 21, 25, 53, 8080, 3306]),
            'protocol': random.choice([6, 17]),
            'packet_length': random.randint(64, 1500),
            'tcp_flags': random.choice([2, 16, 18, 24]),
            'packets_per_second': random.uniform(1, 50),
            'bytes_per_second': random.uniform(100, 5000),
            'unique_dst_ports': random.randint(1, 5),
            'connection_count': random.randint(1, 10),
            'avg_packet_size': random.uniform(100, 1000)
        }
    
    def generate_dos_packet(self):
        """Generate a DoS attack packet pattern."""
        attacker = random.choice(self.attacker_ips)
        target = random.choice(self.server_ips)
        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': attacker,
            'dst_ip': target,
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice([80, 443]),
            'protocol': 6,
            'packet_length': random.randint(40, 100),
            'tcp_flags': random.choice([2, 18]),
            'packets_per_second': random.uniform(500, 2000),
            'bytes_per_second': random.uniform(50000, 200000),
            'unique_dst_ports': random.randint(1, 3),
            'connection_count': random.randint(100, 500),
            'avg_packet_size': random.uniform(40, 80)
        }
    
    def generate_arp_spoof_packet(self):
        """Generate an ARP spoofing packet pattern."""
        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': random.choice(self.attacker_ips),
            'dst_ip': random.choice(self.normal_ips),
            'src_port': 0,
            'dst_port': 0,
            'protocol': 0,
            'packet_length': random.randint(28, 60),
            'tcp_flags': 0,
            'packets_per_second': random.uniform(10, 100),
            'bytes_per_second': random.uniform(500, 5000),
            'unique_dst_ports': 0,
            'connection_count': random.randint(50, 200),
            'avg_packet_size': random.uniform(28, 60)
        }
    
    def generate_port_scan_packet(self):
        """Generate a port scan packet pattern."""
        attacker = random.choice(self.attacker_ips)
        target = random.choice(self.server_ips)
        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': attacker,
            'dst_ip': target,
            'src_port': random.randint(1024, 65535),
            'dst_port': random.randint(1, 1024),
            'protocol': 6,
            'packet_length': random.randint(40, 80),
            'tcp_flags': 2,
            'packets_per_second': random.uniform(100, 500),
            'bytes_per_second': random.uniform(5000, 20000),
            'unique_dst_ports': random.randint(50, 500),
            'connection_count': random.randint(50, 200),
            'avg_packet_size': random.uniform(40, 60)
        }
    
    def generate_packet(self):
        """Generate a random packet (normal or attack)."""
        if random.random() < self.attack_probability:
            attack_type = random.choice(['dos', 'arp', 'portscan'])
            if attack_type == 'dos':
                return self.generate_dos_packet()
            elif attack_type == 'arp':
                return self.generate_arp_spoof_packet()
            else:
                return self.generate_port_scan_packet()
        else:
            return self.generate_normal_packet()
    
    def generate_batch(self, count=50, attack_ratio=0.3):
        """Generate a batch of packets with specified attack ratio."""
        self.attack_probability = attack_ratio
        packets = []
        for _ in range(count):
            packets.append(self.generate_packet())
        return packets
    
    def _capture_loop(self, interval=0.5, max_packets=100):
        """Internal loop for simulated packet capture."""
        packet_count = 0
        while self.is_running and packet_count < max_packets:
            packet = self.generate_packet()
            self.packets.append(packet)
            packet_count += 1
            time.sleep(interval)
    
    def start_capture(self, interval=0.5, max_packets=100):
        """Start simulated packet capture in a background thread."""
        if self.is_running:
            return False
        
        self.is_running = True
        self.packets = []
        self.thread = threading.Thread(
            target=self._capture_loop,
            args=(interval, max_packets)
        )
        self.thread.daemon = True
        self.thread.start()
        return True
    
    def stop_capture(self):
        """Stop the simulated packet capture."""
        self.is_running = False
        if self.thread:
            self.thread.join(timeout=2)
        return self.packets
    
    def get_captured_packets(self):
        """Get all captured packets."""
        return self.packets.copy()
    
    def clear_packets(self):
        """Clear captured packets."""
        self.packets = []


def try_live_capture(interface='eth0', count=10, timeout=5):
    """
    Attempt live packet capture using Scapy.
    Falls back to simulation if capture fails due to permissions.
    """
    try:
        from scapy.all import sniff, IP, TCP, UDP, ARP
        
        packets = sniff(iface=interface, count=count, timeout=timeout)
        
        parsed_packets = []
        for pkt in packets:
            packet_data = {
                'timestamp': datetime.now().isoformat(),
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
        
        return parsed_packets, True
        
    except Exception as e:
        print(f"Live capture failed: {e}")
        print("Falling back to simulated capture...")
        simulator = PacketSimulator()
        return simulator.generate_batch(count), False


packet_simulator = PacketSimulator()
