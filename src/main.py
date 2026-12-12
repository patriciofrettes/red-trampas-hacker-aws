import os
import signal
import socket
import threading
import time

from dotenv import load_dotenv

from honeypot_ssh import HOST, SSH_PORT, get_or_create_host_keys, handle_connection
from honeypot_telnet import run_telnet_server
from writer_uploader import flush_to_csv_and_s3

load_dotenv()

FLUSH_INTERVAL = int(os.getenv("FLUSH_INTERVAL_SECONDS", "1800"))
stop_event = threading.Event()


def handle_sigint(signum, frame):
    print("\n[MAIN] Señal de cierre recibida...")
    stop_event.set()


def run_ssh_server():
    host_keys = get_or_create_host_keys()
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((HOST, SSH_PORT))
    server_sock.listen(100)
    server_sock.settimeout(1.0)

    key_names = ", ".join(k.get_name() for k in host_keys)
    print(f"[HONEYPOT] Escuchando SSH real en {HOST}:{SSH_PORT} (claves: {key_names})...")

    try:
        while not stop_event.is_set():
            try:
                client_sock, addr = server_sock.accept()
            except TimeoutError:
                continue
            t = threading.Thread(
                target=handle_connection,
                args=(client_sock, addr, host_keys),
                daemon=True,
            )
            t.start()
    finally:
        server_sock.close()


def periodic_flusher():
    while not stop_event.wait(FLUSH_INTERVAL):
        try:
            flush_to_csv_and_s3()
        except Exception as e:
            print(f"[ERROR-FLUSH] {e}")


def main():
    signal.signal(signal.SIGINT, handle_sigint)
    signal.signal(signal.SIGTERM, handle_sigint)

    print(f"[MAIN] Iniciando Honeypot SSH+Telnet (flush cada {FLUSH_INTERVAL}s)...")

    threads = [
        threading.Thread(target=run_ssh_server, daemon=True),
        threading.Thread(target=run_telnet_server, args=(stop_event,), daemon=True),
        threading.Thread(target=periodic_flusher, daemon=True),
    ]
    for t in threads:
        t.start()

    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    finally:
        print("[MAIN] Guardando eventos pendientes en CSV...")
        flush_to_csv_and_s3()


if __name__ == "__main__":
    main()