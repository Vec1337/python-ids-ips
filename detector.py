from scapy.all import IP

from rules import (
    detect_port_scan,
    detect_syn_flood,
    detect_ssh_bruteforce
)

from config import DEBUG


def analyze_packet(packet):

    # Early drop (non-IP traffic)
    if not packet.haslayer(IP):
        return

    # Debug mode
    if DEBUG:
        print(packet.summary())

    # Detection pipeline
    detect_port_scan(packet)
    detect_syn_flood(packet)
    detect_ssh_bruteforce(packet)
