import logging
import os
import signal
import socket
import threading
from pathlib import Path

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from dotenv import load_dotenv

from writer_uploader import flush_to_csv_and_s3, record_event

load_dotenv()

logging.getLogger("paramiko").setLevel(logging.CRITICAL)

HOST = "0.0.0.0"
SSH_PORT = int(os.getenv("SSH_PORT", "2222"))
FLUSH_INTERVAL = int(os.getenv("FLUSH_INTERVAL_SECONDS", "1800")) 
SESSION_TIMEOUT = int(os.getenv("SSH_SESSION_TIMEOUT", "60"))

DATA_DIR = Path("data")
HOST_KEY_PATH = DATA_DIR / "ssh_host_rsa.key"
ECDSA_KEY_PATH = DATA_DIR / "ssh_host_ecdsa.key"
ED25519_KEY_PATH = DATA_DIR / "ssh_host_ed25519.key"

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


def get_or_create_host_keys() -> list[paramiko.PKey]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    keys: list[paramiko.PKey] = []

    keys.append(get_or_create_host_key())

    try:
        if ECDSA_KEY_PATH.exists():
            ecdsa_key = paramiko.ECDSAKey(filename=str(ECDSA_KEY_PATH))
        else:
            ecdsa_key = paramiko.ECDSAKey.generate()
            ecdsa_key.write_private_key_file(str(ECDSA_KEY_PATH))
        keys.append(ecdsa_key)
    except Exception as e:
        print(f"[WARN] No se pudo cargar clave ECDSA: {e}")

    try:
        if not ED25519_KEY_PATH.exists():
            priv = ed25519.Ed25519PrivateKey.generate()
            pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.OpenSSH,
                encryption_algorithm=serialization.NoEncryption(),
            )
            ED25519_KEY_PATH.write_bytes(pem)
        keys.append(paramiko.Ed25519Key(filename=str(ED25519_KEY_PATH)))
    except Exception as e:
        print(f"[WARN] No se pudo cargar clave Ed25519: {e}")

    return keys


class HoneypotSSHServer(paramiko.ServerInterface):
    def __init__(self, client_ip: str, client_port: int, transport: paramiko.Transport):
        self.client_ip = client_ip
        self.client_port = client_port
        self.transport = transport
        self._interactive_user = ""

    def get_allowed_auths(self, username: str) -> str:
        return "password,keyboard-interactive"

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
        print(
            f"[ATAQUE SSH] {self.client_ip}:{self.client_port} -> "
            f"user='{username}' pass='{password}' banner='{banner}'"
        )
        return paramiko.AUTH_FAILED

    def check_auth_interactive(self, username: str, submethods: str):
        self._interactive_user = username
        query = paramiko.InteractiveQuery("", "")
        query.add_prompt("Password: ", echo=False)
        return query

    def check_auth_interactive_response(self, responses: list[str]) -> int:
        password = responses[0] if responses else ""
        return self.check_auth_password(self._interactive_user, password)


def handle_connection(
    client_sock: socket.socket,
    addr: tuple,
    host_keys: paramiko.PKey | list[paramiko.PKey],
):
    client_ip, client_port = addr[0], addr[1]
    transport = None
    try:
        transport = paramiko.Transport(client_sock)
        transport.local_version = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
        transport.banner_timeout = 15
        transport.handshake_timeout = 15

        if isinstance(host_keys, (list, tuple)):
            for key in host_keys:
                transport.add_server_key(key)
        else:
            transport.add_server_key(host_keys)

        server = HoneypotSSHServer(client_ip, client_port, transport)
        transport.start_server(server=server)

        channel = transport.accept(SESSION_TIMEOUT)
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
    host_keys = get_or_create_host_keys()

    flusher_thread = threading.Thread(target=periodic_flusher, daemon=True)
    flusher_thread.start()

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((HOST, SSH_PORT))
    server_sock.listen(100)
    server_sock.settimeout(1.0)

    key_names = ", ".join(k.get_name() for k in host_keys)
    print(
        f"[HONEYPOT] Escuchando SSH en {HOST}:{SSH_PORT} "
        f"(claves: {key_names} | timeout: {SESSION_TIMEOUT}s | flush cada {FLUSH_INTERVAL}s)..."
    )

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
        print("[HONEYPOT] Guardando eventos pendientes en CSV...")
        flush_to_csv_and_s3()
        server_sock.close()


if __name__ == "__main__":
    start_honeypot()