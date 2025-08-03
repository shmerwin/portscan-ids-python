"""
Simple IDS zur Erkennung von Portscans auf der Loopback-Schnittstelle.
Sendet einen Alarm per E-Mail, wenn ein möglicher Portscan erkannt wird.
"""

from scapy.all import sniff
import time
import smtplib
from email.mime.text import MIMEText

# Konfiguration 
SENDER = "" # Absender-Adresse
RECIPIENT = "" # Zieladresse für Alarmmails
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = SENDER
SMTP_PASS = "" # App-Passwort verwenden

# IDS-Einstellungen
PORTSCAN_WINDOW = 5 # Sekunden an Scanzeit
PORTSCAN_THRESHOLD = 10 # Ports innerhalb dieses Fensters für einen Alarm
MAIL_SENT = False # Nur eine Mail pro Start

# Dictionary für gescannte Ports pro Quelle
ports = {}

def send_alert_mail(subject, body):
    """
    Sendet eine Alarm-E-Mail mit Betreff und Text.

    Die Funktion sorgt dafür, dass pro Programmlauf maximal eine Mail rausgeht.
    Args:
        subject (str): Betreffzeile der Mail
        body (str): Mailtext
    """
    global MAIL_SENT
    if MAIL_SENT:
        return

    msg = MIMEText(body)
    msg['Subject'] = subject
    msg['From'] = SENDER
    msg['To'] = RECIPIENT

    try:
        # SMTP-Verbindung mit TLS-Verschlüsselung aufbauen und Mail senden
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.sendmail(SENDER, RECIPIENT, msg.as_string())
        print("Mail versendet!")
        MAIL_SENT = True
    except Exception as e:
        print(f"(!) Mailversand fehlgeschlagen: {e}")

def packet_callback(packet):
    """
    Callback für jedes abgefangene Paket.
    Erkennt Portscans, indem für jede Quell-IP gezählt wird,
    wie viele unterschiedliche Ports in kurzer Zeit angesprochen werden.
    """
    global MAIL_SENT
    # Nur TCP/IP Pakete
    if packet.haslayer('IP') and packet.haslayer('TCP'):
        src_ip = packet['IP'].src
        dst_port = packet['TCP'].dport
        jetzt = time.time()

        # Wenn es noch keine Scans von der IP gab, wird eine neue Liste angelegt
        if src_ip not in ports:
            ports[src_ip] = []
        ports[src_ip].append((dst_port, jetzt))

        # Alte Einträge entfernen
        neue_liste = []
        for p, t in ports[src_ip]:
            if t > (jetzt - PORTSCAN_WINDOW):
                neue_liste.append((p, t))
        ports[src_ip] = neue_liste


        unique_ports = set()
        for p, _ in ports[src_ip]:
            unique_ports.add(p)
        if len(unique_ports) > PORTSCAN_THRESHOLD and not MAIL_SENT:
            print(f"\n[ALERT] Possible port scan from {src_ip}! Ports: {sorted(unique_ports)}")
            subject = f"ALERT: Portscan detected from {src_ip}"
            body = f"Portscan von {src_ip} erkannt!\nZielports: {sorted(unique_ports)}\nZeit: {time.ctime(jetzt)}"
            send_alert_mail(subject, body)

if __name__ == "__main__":
    print("Starte IDS")
    print(f"Sende Mail an {RECIPIENT}, wenn mehr als {PORTSCAN_THRESHOLD} Ports in {PORTSCAN_WINDOW} Sekunden gescannt werden.")
    # Sniff auf TCP-Pakete lokaler Schnittstelle
    sniff(filter="tcp", prn=packet_callback, iface="lo")
