from scapy.all import sniff
from detector import analyze_packet
from config import INTERFACE


def start_sniffing():
    
    print("[IDS] Pokretanje mrežnog nadzora...")

    try:
        sniff(
            iface=INTERFACE,
            prn=analyze_packet,
            store=False
        )

    except KeyboardInterrupt:
        print("\n[IDS] Zaustavljen od strane korisnika.")

    except Exception as e:
        print(f"[IDS] Greška u snifferu: {e}")
