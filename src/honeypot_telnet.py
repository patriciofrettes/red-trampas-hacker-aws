import os
import socket
import threading

from dotenv import load_dotenv

from writer_uploader import record_event

load_dotenv()

HOST = "0.0.0.0"
TELNET_PORT = int(os.getenv("TELNET_PORT", "2323"))
MAX_ATTEMPTS = int(os.getenv("TELNET_MAX_ATTEMPTS", "5"))
MAX_LINE_BYTES = 256
MAX_BUFFER_BYTES = 1024

IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240


def _sanitize_ascii(raw: bytes) -> str:
    return "".join(chr(b) for b in raw if 32 <= b <= 126).strip()


class TelnetLineReader:
    def __init__(self, conn: socket.socket):
        self.conn = conn
        self.raw_buf = bytearray()
        self.clean_buf = bytearray()
        self.eof = False

    def _drain_iac(self) -> None:
        i = 0
        n = len(self.raw_buf)
        while i < n:
            b = self.raw_buf[i]
            if b != IAC:
                self.clean_buf.append(b)
                i += 1
                continue

            if i + 1 >= n:
                if self.eof:
                    i += 1
                break

            cmd = self.raw_buf[i + 1]
            if cmd == IAC:
                i += 2
            elif cmd in (WILL, WONT, DO, DONT):
                if i + 2 >= n:
                    if self.eof:
                        i = n
                    break
                i += 3
            elif cmd == SB:
                j = i + 2
                found_se = False
                while j + 1 < n:
                    if self.raw_buf[j] == IAC and self.raw_buf[j + 1] == SE:
                        i = j + 2
                        found_se = True
                        break
                    j += 1
                if not found_se:
                    if self.eof:
                        i = n
                    break
            else:
                i += 2

        if i > 0:
            del self.raw_buf[:i]

    def _pop_line(self) -> str | None:
        n = len(self.clean_buf)
        idx = -1
        skip = 1

        for k in range(n):
            b = self.clean_buf[k]
            if b == 10:
                idx = k
                skip = 1
                break
            if b == 13:
                if k + 1 < n:
                    if self.clean_buf[k + 1] in (10, 0):
                        idx = k
                        skip = 2
                    else:
                        idx = k
                        skip = 1
                    break
                if self.eof:
                    idx = k
                    skip = 1
                    break
                break

        if idx != -1:
            line = bytes(self.clean_buf[:idx])
            del self.clean_buf[: idx + skip]
            return _sanitize_ascii(line)

        if self.eof and self.clean_buf:
            line = bytes(self.clean_buf)
            self.clean_buf.clear()
            return _sanitize_ascii(line)

        return None

    def read_line(self) -> str | None:
        while True:
            self._drain_iac()
            line = self._pop_line()
            if line is not None:
                return line

            if self.eof:
                return None

            if len(self.clean_buf) >= MAX_LINE_BYTES:
                line = bytes(self.clean_buf[:MAX_LINE_BYTES])
                del self.clean_buf[:MAX_LINE_BYTES]
                return _sanitize_ascii(line)

            if len(self.raw_buf) >= MAX_BUFFER_BYTES:
                self.raw_buf.clear()
                return None

            chunk = self.conn.recv(256)
            if not chunk:
                self.eof = True
                continue
            self.raw_buf.extend(chunk)


def _read_line(conn: socket.socket) -> str:
    line = TelnetLineReader(conn).read_line()
    return line or ""


def handle_telnet_connection(client_sock: socket.socket, addr: tuple):
    client_ip, client_port = addr[0], addr[1]
    client_sock.settimeout(15.0)
    reader = TelnetLineReader(client_sock)

    try:
        client_sock.sendall(b"Ubuntu 22.04.3 LTS\r\n")

        for _ in range(MAX_ATTEMPTS):
            client_sock.sendall(b"login: ")
            username = reader.read_line()
            if username is None:
                break
            if not username:
                continue

            client_sock.sendall(b"Password: ")
            password = reader.read_line()
            if password is None:
                break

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
            print(
                f"[ATAQUE TELNET] {client_ip}:{client_port} -> "
                f"user='{username}' pass='{password}'"
            )
            client_sock.sendall(b"\r\nLogin incorrect\r\n")
    except (TimeoutError, ConnectionError, OSError):
        pass
    except Exception as e:
        print(f"[INFO] Error Telnet desde {client_ip}:{client_port} ({e})")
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
            except TimeoutError:
                continue
            t = threading.Thread(
                target=handle_telnet_connection,
                args=(client_sock, addr),
                daemon=True,
            )
            t.start()
    finally:
        server_sock.close()