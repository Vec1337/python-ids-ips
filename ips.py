import subprocess
import time
import threading

from config import MODE
from config import BLOCK_TIME
from logger import log_alert

# ===============================
# STATE
# ===============================

blocked_ips = {}
lock = threading.Lock()


# ===============================
# UNBLOCK LOGIC (cleaner)
# ===============================

def unblock_ip(ip):
    try:
        subprocess.run(
            ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
            check=True
        )

        with lock:
            blocked_ips.pop(ip, None)

        log_alert(f"[IPS] IP odblokiran: {ip}")

    except subprocess.CalledProcessError:
        log_alert(f"[IPS] Greška kod odblokiranja IP: {ip}")


# ===============================
# TIMER-BASED UNBLOCK (safe)
# ===============================

def schedule_unblock(ip):
    time.sleep(BLOCK_TIME)
    unblock_ip(ip)


# ===============================
# MAIN IPS FUNCTION
# ===============================

def block_ip(ip):

    # IDS mode → samo log, bez blokiranja
    if MODE == "IDS":
        log_alert(f"[IDS MODE] Detektiran napad s IP {ip} (blokiranje isključeno)")
        return

    with lock:
        if ip in blocked_ips:
            return

        try:
            subprocess.run(
                ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
                check=True
            )

            blocked_ips[ip] = time.time()

            log_alert(f"[IPS] Blokirana IP adresa: {ip}")

            # background unblock thread
            thread = threading.Thread(
                target=schedule_unblock,
                args=(ip,),
                daemon=True
            )
            thread.start()

        except subprocess.CalledProcessError:
            log_alert(f"[IPS] Greška kod blokiranja IP: {ip}")


# ===============================
# OPTIONAL HELPERS (BONUS)
# ===============================

def is_blocked(ip):
    with lock:
        return ip in blocked_ips
