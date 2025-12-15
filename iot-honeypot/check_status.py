#!/usr/bin/env python3
"""
IoT Honeypot Status Checker
Shows which honeypot services are live and responding.
"""

import socket
import sys
from datetime import datetime

# ANSI colors for terminal
class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    BOLD = '\033[1m'
    END = '\033[0m'

def check_tcp_port(host, port, timeout=2):
    """Check if a TCP port is open."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.close()
        return True
    except:
        return False

def check_udp_port(host, port, timeout=2):
    """Check if UDP port responds (for CoAP)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        # Send CoAP ping
        s.sendto(bytes([0x40, 0x00, 0x00, 0x01]), (host, port))
        s.recvfrom(1024)
        s.close()
        return True
    except:
        return False

def get_banner(host, port, timeout=2):
    """Try to get service banner."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        
        if port == 2222:  # SSH
            banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
            s.close()
            return banner[:50]
        elif port == 2323:  # Telnet
            s.recv(1024)  # Skip initial data
            s.close()
            return "BusyBox Telnet"
        elif port == 8080:  # HTTP
            s.send(b"GET / HTTP/1.0\r\n\r\n")
            response = s.recv(1024).decode('utf-8', errors='ignore')
            s.close()
            if "200" in response:
                return "HTTP OK"
            return "HTTP Active"
        else:
            s.close()
            return "Active"
    except:
        return ""

def main():
    host = 'localhost'
    
    print(f"""
{Colors.CYAN}{Colors.BOLD}
    ╔═══════════════════════════════════════════════════════════════╗
    ║              🛡️  IoT HONEYPOT STATUS CHECK  🛡️                 ║
    ╠═══════════════════════════════════════════════════════════════╣
    ║  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S'):<43}     ║
    ║  Host: {host:<45}     ║
    ╚═══════════════════════════════════════════════════════════════╝
{Colors.END}""")

    services = [
        ("HTTP (Web Interface)", 8080, "tcp", "Fake IoT device login pages"),
        ("Telnet", 2323, "tcp", "Shell emulation, credential capture"),
        ("SSH", 2222, "tcp", "Secure shell honeypot"),
        ("MQTT", 1883, "tcp", "IoT message broker"),
        ("CoAP", 5683, "udp", "Constrained Application Protocol"),
        ("Dashboard", 5000, "tcp", "Web monitoring interface"),
    ]
    
    print(f"    {'SERVICE':<25} {'PORT':<8} {'STATUS':<12} {'INFO'}")
    print(f"    {'-'*70}")
    
    active_count = 0
    
    for name, port, proto, description in services:
        if proto == "tcp":
            is_active = check_tcp_port(host, port)
        else:
            is_active = check_udp_port(host, port)
        
        if is_active:
            active_count += 1
            status = f"{Colors.GREEN}● LIVE{Colors.END}"
            banner = get_banner(host, port) if proto == "tcp" else "UDP Active"
            info = banner if banner else description
        else:
            status = f"{Colors.RED}○ DOWN{Colors.END}"
            info = f"{Colors.YELLOW}Not responding{Colors.END}"
        
        print(f"    {name:<25} {port:<8} {status:<20} {info}")
    
    print(f"    {'-'*70}")
    
    # Summary
    if active_count == len(services):
        summary_color = Colors.GREEN
        summary_icon = "✓"
        summary_text = "ALL SERVICES OPERATIONAL"
    elif active_count > 0:
        summary_color = Colors.YELLOW
        summary_icon = "!"
        summary_text = f"{active_count}/{len(services)} SERVICES RUNNING"
    else:
        summary_color = Colors.RED
        summary_icon = "✗"
        summary_text = "HONEYPOT NOT RUNNING"
    
    print(f"""
    {summary_color}{Colors.BOLD}[{summary_icon}] {summary_text}{Colors.END}
    """)
    
    if active_count > 0:
        print(f"""    {Colors.CYAN}Dashboard URL:{Colors.END} http://localhost:5000
    {Colors.CYAN}HTTP Honeypot:{Colors.END} http://localhost:8080
    """)
    else:
        print(f"""    {Colors.YELLOW}Start the honeypot with:{Colors.END}
    python main.py
    """)

if __name__ == "__main__":
    main()

