#!/usr/bin/env python3
"""
CYBER_SCOPE Agent — Envoie les métriques au serveur de monitoring.
Améliorations :
  - Reconnexion automatique si le serveur est indisponible
  - Framing par newline pour un protocole fiable
  - Envoi des services (ports en écoute)
  - Gestion propre des erreurs
"""

import socket
import psutil
import time
import json
import sys

SERVER_IP = "192.168.1.7"  # IP du serveur CYBER_SCOPE
PORT = 9999
SEND_INTERVAL = 5  # secondes entre chaque envoi
RECONNECT_DELAY = 5  # secondes avant reconnexion


def get_services():
    """Détecte les services en écoute sur la machine."""
    services = []
    seen_ports = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == "LISTEN" and conn.laddr:
                port = conn.laddr.port
                if port not in seen_ports:
                    seen_ports.add(port)
                    # Identifier le processus si possible
                    try:
                        proc = psutil.Process(conn.pid)
                        name = proc.name()
                        services.append(f"{name}:{port}")
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        services.append(f"unknown:{port}")
    except psutil.AccessDenied:
        pass
    return sorted(services)


def collect_metrics():
    """Collecte toutes les métriques système."""
    return {
        "cpu": psutil.cpu_percent(interval=1),
        "ram": psutil.virtual_memory().percent,
        "disk": psutil.disk_usage("/").percent,
        "services": get_services(),
    }


def send_data(sock, data):
    """Envoie les données JSON délimitées par un newline."""
    message = json.dumps(data) + "\n"
    sock.sendall(message.encode("utf-8"))


def main():
    

    while True:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((SERVER_IP, PORT))
            sock.settimeout(None)
            print(f"[Agent] Connected ✓")

            while True:
                metrics = collect_metrics()
                print(f"  CPU={metrics['cpu']:.1f}%  "
                      f"RAM={metrics['ram']:.1f}%  "
                      f"DISK={metrics['disk']:.1f}%  "
                      f"Services={len(metrics['services'])}")
                send_data(sock, metrics)
                time.sleep(SEND_INTERVAL)

        except ConnectionRefusedError:
            print(f"[Agent] Server refused connection. "
                  f"Retrying in {RECONNECT_DELAY}s …")
        except ConnectionResetError:
            print(f"[Agent] Connection reset by server. "
                  f"Reconnecting in {RECONNECT_DELAY}s …")
        except socket.timeout:
            print(f"[Agent] Connection timed out. "
                  f"Reconnecting in {RECONNECT_DELAY}s …")
        except OSError as e:
            print(f"[Agent] Network error: {e}. "
                  f"Reconnecting in {RECONNECT_DELAY}s …")
        except KeyboardInterrupt:
            print("\n[Agent] Stopped by user.")
            if sock:
                sock.close()
            sys.exit(0)
        except Exception as e:
            print(f"[Agent] Unexpected error: {e}. "
                  f"Reconnecting in {RECONNECT_DELAY}s …")
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass

        time.sleep(RECONNECT_DELAY)


if __name__ == "__main__":
    main()