from datetime import datetime
from config import LOG_FILE

def log_alert(message):
   
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alert = f"[{timestamp}] {message}"

    # Ispis na ekran
    print(alert)

    # Upis u datoteku
    with open(LOG_FILE, "a") as f:
        f.write(alert + "\n")
