# ===============================
#      MINI IDS - CONFIG
# ===============================

# -------------------------------
# SYSTEM
# -------------------------------
INTERFACE = None
LOG_FILE = "ids_alerts.log"
DEBUG = False
MODE = "IPS"   # IDS / IPS
BLOCK_TIME = 60

# -------------------------------
# NETWORK
# -------------------------------
SERVER_IP = "192.168.221.133"
SSH_PORT = 22

# -------------------------------
# TIME WINDOWS
# -------------------------------
DEFAULT_TIME_WINDOW = 5
PORT_SCAN_TIME_WINDOW = 5
SYN_FLOOD_TIME_WINDOW = 5
SSH_TIME_WINDOW = 30

# -------------------------------
# THRESHOLDS
# -------------------------------
PORT_SCAN_THRESHOLD = 15
SYN_FLOOD_THRESHOLD = 100
SSH_BRUTE_FORCE_THRESHOLD = 10


# -------------------------------
# TRUSTED HOSTS
# -------------------------------
WHITELIST = [
    "127.0.0.1",
    "192.168.221.1",
    "192.168.221.100"
]
