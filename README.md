# Python IDS/IPS

A lightweight network-based Intrusion Detection and Prevention System (IDS/IPS) developed in Python using the Scapy library.

## Features

- Real-time network packet capture using Scapy
- Port scan detection
- SYN flood detection
- SSH brute-force detection
- Heuristic and behavior-based detection
- Configurable detection thresholds and time windows
- Security event logging
- IDS and IPS operating modes
- Automatic IP blocking using `iptables`
- Automatic IP unblocking
- Trusted IP whitelist

## Project Structure

| File | Description |
|---|---|
| `main.py` | Application entry point |
| `sniffer.py` | Captures network traffic using Scapy |
| `detector.py` | Processes captured packets |
| `rules.py` | Implements attack detection rules |
| `ips.py` | Handles IP blocking and unblocking |
| `logger.py` | Logs security events |
| `state.py` | Stores temporary detection state |
| `config.py` | System configuration |

## Detection Rules

| Attack | Threshold | Time Window |
|---|---:|---:|
| Port Scan | 15 unique TCP ports | 5 seconds |
| SYN Flood | 100 SYN packets | 5 seconds |
| SSH Brute Force | 10 SSH connection attempts | 30 seconds |

The detection mechanism uses a heuristic, behavior-based approach. Network activity is monitored within defined time windows and compared against configurable thresholds.

## Requirements

- Linux
- Python 3
- Scapy
- iptables
- Root privileges

Install Scapy:

    pip3 install scapy

## Usage

Start the IDS/IPS system with:

    sudo python3 main.py

The system starts capturing and analyzing network traffic on the configured interface.

To stop the system:

    Ctrl + C

## Operating Modes

The operating mode can be configured in `config.py`.

### IDS Mode

    MODE = "IDS"

In IDS mode, the system detects suspicious activity and logs security alerts, but does not block the source IP address.

### IPS Mode

    MODE = "IPS"

In IPS mode, the system detects suspicious activity and automatically blocks the source IP address using `iptables`.

Blocked IP addresses are automatically unblocked after the configured blocking period.

## Testing

The system was designed and tested in a controlled virtual laboratory environment using:

- Nmap – port scanning
- hping3 – SYN flood
- Hydra – SSH brute-force

Example port scan:

    nmap -sS <SERVER_IP>

Example SYN flood:

    hping3 -S -p 22 --flood <SERVER_IP>

> Only perform security testing on systems and networks for which you have explicit authorization.

## Limitations

- Primarily supports IPv4/TCP traffic
- No dedicated UDP or ICMP detection rules
- No Deep Packet Inspection (DPI)
- SSH brute-force detection does not analyze authentication results
- IPS functionality depends on Linux `iptables`
- Detection state is stored in memory
