#!/usr/bin/env python3
# real_scanner.py — Real-Time Network Port Scanner

import socket
import sys
from datetime import datetime

print("=" * 50)
print("     🔐 Real-Time Network Port Scanner")
print("=" * 50)

# Get user input
target     = input("Target IP or Hostname: ")
start_port = int(input("Start port: "))
end_port   = int(input("End port: "))

# Your custom categorization lists
DANGEROUS = [23, 3389, 4444, 6666, 1337, 31337]
WEB       = [80, 443, 8080, 8443]
REMOTE    = [22, 2222, 3389]

# Resolve target to IP address (handles hostnames like 'google.com')
try:
    target_ip = socket.gethostbyname(target)
except socket.gaierror:
    print("\n[!] Error: Could not resolve hostname. Exiting.")
    sys.exit()

print(f"\n[*] Scanning {target_ip} | Ports {start_port}-{end_port}")
print(f"[*] Scan started at: {str(datetime.now())}")
print("-" * 50)

open_ports   = []
danger_ports = []

try:
    for port in range(start_port, end_port + 1):
        # Create a socket object
        # AF_INET = IPv4, SOCK_STREAM = TCP
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        
        # Set a timeout so it doesn't hang forever on closed ports (1 second max)
        s.settimeout(1.0)
        
        # Attempt to connect to the target IP and port
        result = s.connect_ex((target_ip, port))
        
        # connect_ex returns 0 if the connection was successful
        if result == 0:
            # The port is open! Now classify it:
            if port in DANGEROUS:
                print(f"[!!!] Port {port:5} — OPEN & DANGEROUS!")
                danger_ports.append(port)
                open_ports.append(port)
            elif port in WEB:
                print(f"[+]  Port {port:5} — OPEN (Web service)")
                open_ports.append(port)
            elif port in REMOTE:
                print(f"[*]  Port {port:5} — OPEN (Remote access)")
                open_ports.append(port)
            else:
                print(f"[+]  Port {port:5} — OPEN (Unknown service)")
                open_ports.append(port)
                
        # Close the socket connection
        s.close()

except KeyboardInterrupt:
    print("\n[!] Scan intercepted by user. Exiting.")
    sys.exit()

except socket.error:
    print("\n[!] Could not connect to server.")
    sys.exit()

print("-" * 50)
print(f"[*] Scan complete on {target_ip}")
print(f"[+] Found open ports : {open_ports}")
print(f"[!] Dangerous open   : {danger_ports}")
print("=" * 50)
