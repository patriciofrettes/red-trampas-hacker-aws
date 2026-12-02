import os
import socket
import threading

from dotenv import load_dotenv

from writer_uploader import record_event

load_dotenv()

HOST = "0.0.0.0"
TELNET_PORT = int(os.getenv("TELNET_PORT", "2323"))


def _read_line(conn: socket.socket) -> str:
    data = b""
    while b"\n" not in data and len(data) < 256:
        chunk = conn.recv(64)
        if not chunk:
            break
        data += chunk
    # Limpia caracteres de control de Telnet y saltos de línea
    text = "".join(chr(b) for b in data if 32 <= b <= 126)
    return text.strip()


def handle_telnet_connection(client_sock: socket.socket, addr: tuple):
    client_ip, client_port = addr[0], addr[1]
    client_sock.settimeout(15.0)
    try:
        client_sock.sendall(b"Ubuntu 22.04.3 LTS\r\nlogin: ")
        username = _read_line(client_sock)
        if not username:
            return

        client_sock.sendall(b"Password: ")
        password = _read_line(client_sock)

        record_event(
            src_ip=client_ip,
            src_port=client_port,
            dst_port=TELNET_PORT,
            protocol="telnet",
            username=username,
            password=password,
            auth_success=False,
            client_banner="",
        )
        print(f"[ATAQUE TELNET] {client_ip}:{client_port} -> user='{username}' pass='{password}'")
        client_sock.sendall(b"\r\nLogin incorrect\r\n")
    except Exception:
        pass
    finally:
        client_sock.close()


def run_telnet_server(stop_event: threading.Event):
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((HOST, TELNET_PORT))
    server_sock.listen(100)
    server_sock.settimeout(1.0)

    print(f"[HONEYPOT] Escuchando Telnet en {HOST}:{TELNET_PORT}...")

    try:
        while not stop_event.is_set():
            try:
                client_sock, addr = server_sock.accept()
            except socket.timeout:
                continue
            t = threading.Thread(
                target=handle_telnet_connection,
                args=(client_sock, addr),
                daemon=True,
            )
            t.start()
    finally:
        server_sock.close()