"""
Einfacher multi-threaded Portscanner in Python.

Scannt einen Zielhost auf einen wählbaren Bereich von TCP-Ports und gibt aus,
welche Ports offen oder geschlossen sind. Unterstützt viele gleichzeitige Verbindungen
per ThreadPoolExecutor.
"""

import socket
import concurrent.futures
import argparse
import time

def scan_port(host, port):
    """
    Versucht, einen TCP-Port auf dem Zielhost zu öffnen.

    Args:
        host (str): Zielhost (IP oder Hostname)
        port (int): Zu scannender Port

    Returns:
        tuple: (Portnummer, 'OPEN' oder 'CLOSED')
    """
    # TCP-Socket erzeugen
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Falls keine Antwort nach 1 Sekunde, wird der Versuch abgebrochen
    s.settimeout(1)
    try:
        s.connect((host, port))
        # Wenn connect() funktioniert, ist der Port offen
        return (port, "OPEN")
    except:
        # Kommt keine Verbindung, ist der Port wahrscheinlich geschlossen
        return (port, "CLOSED")
    finally:
        s.close() # Socket schließen

def main():
    """
    Liest die Kommandozeilenargumente, startet den parallelen Portscan
    und gibt die Ergebnisse aus.
    """
    parser = argparse.ArgumentParser(description="Multi-Threaded Portscanner")
    parser.add_argument('-H', '--host', required=True, help="Zielhost (z.B. 127.0.0.1 für localhost)")
    parser.add_argument('-s', '--start', type=int, required=True, help="Startport (z.B. 20)")
    parser.add_argument('-e', '--end', type=int, required=True, help="Endport (z.B. 100)")
    args = parser.parse_args()

    results = [] # Hier landen alle Scan-Ergebnisse mit dem Port und dem Status
    futures = set() # Set zum Sammeln aller parallelen Scans

    print(f"Scanne Host {args.host} von Port {args.start} bis {args.end}")

    start_time = time.time()

    # Mit ThreadPoolExecutor bis zu 100 Ports gleichzeitig prüfen
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        # Für jeden Port im Bereich einen Scan-Thread anlegen
        for port in range(args.start, args.end + 1):
            futures.add(executor.submit(scan_port, args.host, port))
        # Sobald ein Port fertig ist, wird das Ergebnis in die Liste gepackt
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())

    duration = time.time() - start_time

    # Ergebnisse sortieren und anzeigen
    results.sort()
    print("\nPort   Status")
    for port, status in results:
        print(f"{port:<6} {status}")
    print(f"\nFertig in {duration:.2f} Sekunden.")

if __name__ == "__main__":
    # Start
    main()
