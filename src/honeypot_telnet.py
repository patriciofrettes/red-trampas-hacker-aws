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

            cmd = self.raw_buf