import time
from scapy.all import IP, TCP

from config import (
    PORT_SCAN_TIME_WINDOW,
    PORT_SCAN_THRESHOLD,
    SYN_FLOOD_THRESHOLD,
    SYN_FLOOD_TIME_WINDOW,
    SERVER_IP,
    SSH_BRUTE_FORCE_THRESHOLD,
    SSH_TIME_WINDOW,
    SSH_PORT,
    WHITELIST
)

from logger import log_alert
from ips import block_ip, blocked_ips


# =====================================================
# STATE STORAGE (heuristics memory)
# =====================================================

from state import (
    port_scan_data,
    syn_data,
    ssh_data,
    alerted
)


# =====================================================
# HELPERS
# =====================================================

def is_valid_target(src_ip, dst_ip):
    if src_ip == SERVER_IP:
        return False
    if dst_ip != SERVER_IP:
        return False
    if src_ip in blocked_ips:
        return False
    return True


def trigger_alert(alert_type, message, ip):
    log_alert(f"[{alert_type.upper()}] {message}")
    if ip in WHITELIST:
        log_alert(f"[WHITELIST] IP {ip} nije blokiran")
        return
    block_ip(ip)


# =====================================================
# PORT SCAN DETECTION
# =====================================================

def detect_port_scan(packet):
    if not (packet.haslayer(IP) and packet.haslayer(TCP)):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    dst_port = packet[TCP].dport

    if not is_valid_target(src_ip, dst_ip):
        return

    now = time.time()

    port_scan_data[src_ip].append((dst_port, now))

    # cleanup
    port_scan_data[src_ip] = [
        (p, t) for p, t in port_scan_data[src_ip]
        if now - t <= PORT_SCAN_TIME_WINDOW
    ]

    unique_ports = {p for p, t in port_scan_data[src_ip]}

    if len(unique_ports) >= PORT_SCAN_THRESHOLD:

        last_alert = alerted["port_scan"].get(src_ip, 0)
        if now - last_alert < PORT_SCAN_TIME_WINDOW:
            return

        trigger_alert(
            "port_scan",
            f"Mogući PORT SCAN detektiran s IP {src_ip}",
            src_ip
        )

        alerted["port_scan"][src_ip] = now


# =====================================================
# SYN FLOOD DETECTION (improved model)
# =====================================================

def detect_syn_flood(packet):
    if not (packet.haslayer(IP) and packet.haslayer(TCP)):
        return

    tcp = packet[TCP]

    # samo SYN paketi
    if not (tcp.flags & 0x02):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    if not is_valid_target(src_ip, dst_ip):
        return

    now = time.time()

    syn_data[src_ip].append(now)

    # cleanup
    syn_data[src_ip] = [
        t for t in syn_data[src_ip]
        if now - t <= SYN_FLOOD_TIME_WINDOW
    ]


    if len(syn_data[src_ip]) >= SYN_FLOOD_THRESHOLD:

        last_alert = alerted["syn"].get(src_ip, 0)
        if now - last_alert < SYN_FLOOD_TIME_WINDOW:
            return

        trigger_alert(
            "syn_flood",
            f"Mogući SYN FLOOD detektiran s IP {src_ip}",
            src_ip
        )

        alerted["syn"][src_ip] = now


# =====================================================
# SSH BRUTE FORCE DETECTION
# =====================================================

def detect_ssh_bruteforce(packet):
    if not (packet.haslayer(IP) and packet.haslayer(TCP)):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    dst_port = packet[TCP].dport

    if not is_valid_target(src_ip, dst_ip):
        return

    # samo SSH
    if dst_port != SSH_PORT:
        return

    now = time.time()

    ssh_data[src_ip].append(now)

    # cleanup
    ssh_data[src_ip] = [
        t for t in ssh_data[src_ip]
        if now - t <= SSH_TIME_WINDOW
    ]


    # basic noise filter (reduces false positives)
    if len(set(ssh_data[src_ip])) < 3:
        return

    if len(ssh_data[src_ip]) >= SSH_BRUTE_FORCE_THRESHOLD:

        last_alert = alerted["ssh"].get(src_ip, 0)
        if now - last_alert < SSH_TIME_WINDOW:
            return

        trigger_alert(
            "ssh_bruteforce",
            f"Mogući SSH BRUTE FORCE detektiran s IP {src_ip}",
            src_ip
        )

        alerted["ssh"][src_ip] = now
