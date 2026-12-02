import os
import signal
import socket
import threading
import time
from pathlib import Path

import paramiko
from dotenv import load_dotenv

from writer_uploader import flush_to_csv_and_s3, record_event

load_dotenv()

HOST = "0.0.0.0"
SSH_PORT = int(os.getenv("SSH_PORT", "2222"))
FLUSH_INTERVAL = int(os.getenv("FLUSH_INTERVAL_SECONDS", "1800"))  # 30 min por defecto
HOST_KEY_PATH = Path("data/ssh_host_rsa.key")

stop_event = threading.Event()


def handle_sigint(signum, frame):
    print("\n[HONEYPOT] Señal de cierre recibida...")
    stop_event.set()


def get_or_create_host_key() -> paramiko.RSAKey:
    HOST_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if HOST_KEY_PATH.exists():
        return paramiko.RSAKey(filename=str(HOST_KEY_PATH))
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(HOST_KEY_PATH))
    return key


class HoneypotSSHServer(paramiko.ServerInterface):
    def __init__(self, client_ip: str, client_port: int, transport: paramiko.Transport):
        self.client_ip = client_ip
        self.client_port = client_port
        self.transport = transport

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_auth_password(self, username: str, password: str) -> int:
        banner = getattr(self.transport, "remote_version", "") or ""
        record_event(
            src_ip=self.client_ip,
            src_port=self.client_port,
            dst_port=SSH_PORT,
            protocol="ssh",
            username=username,
            password=password,
            auth_success=False,
            client_banner=banner,
        )
        print(f"[ATAQUE SSH] {self.client_ip}:{self.client_port} -> user='{username}' pass='{password}' banner='{banner}'")
        return paramiko.AUTH_FAILED


def handle_connection(client_sock: socket.socket, addr: tuple, host_key: paramiko.RSAKey):
    client_ip, client_port = addr[0], addr[1]
    transport = None
    try:
        transport = paramiko.Transport(client_sock)
        transport.local_version = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
        transport.add_server_key(host_key)
        server = HoneypotSSHServer(client_ip, client_port, transport)
        transport.start_server(server=server)

        channel = transport.accept(10)
        if channel is not None:
            channel.close()
    except Exception as e:
        print(f"[INFO] Conexion cerrada desde {client_ip}:{client_port} ({e})")
    finally:
        if transport is not None:
            transport.close()
        client_sock.close()


def periodic_flusher():
    while not stop_event.wait(FLUSH_INTERVAL):
        try:
            flush_to_csv_and_s3()
        except Exception as e:
            print(f"[ERROR-FLUSH] {e}")


def start_honeypot():
    signal.signal(signal.SIGINT, handle_sigint)
    host_key = get_or_create_host_key()

    flusher_thread = threading.Thread(target=periodic_flusher, daemon=True)
    flusher_thread.start()

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((HOST, SSH_PORT))
    server_sock.listen(100)
    server_sock.settimeout(1.0)

    print(f"[HONEYPOT] Escuchando SSH real en {HOST}:{SSH_PORT} (flush cada {FLUSH_INTERVAL}s)...")

    try:
        while not stop_event.is_set():
            try:
                client_sock, addr = server_sock.accept()
            except socket.timeout:
                continue
            t = threading.Thread(
                target=handle_connection,
                args=(client_sock, addr, host_key),
                daemon=True,
            )
            t.start()
    finally:
        print("[HONEYPOT] Guardando eventos pendientes en CSV...")
        flush_to_csv_and_s3()
        server_sock.close()


if __name__ == "__main__":
    start_honeypot()