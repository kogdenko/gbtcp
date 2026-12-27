import platform
import socket
import sys
import time

from parameterized import parameterized

import singleton

from framework import Framework
from util import system, wait_process

PORT = 6666

def recv_exact(so, n):
    data = b""
    while len(data) < n:
        chunk = so.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data

class TestSocket(Framework):
    def setUp(self):
        # And epoll
        if platform.system() != "Linux":
            self.skipTest("Configures Linux with `ip`")

        super().setUp()
        self.start_gbtcpd()
        self.api.ModuleLoad(name="socket")
        if0 = self.add_veth_pair()
        pg0 = if0.peer
        self.if0 = if0

        if0.addr = "10.40.0.254"
        if0.network = "10.40.0.0/24"
        pg0.addr = "10.40.0.1"
        #       gbtcp             Linux stack
        #  +-----------+         +-----------+
        #  |    if0    |<------->|    pg0    |
        #  |   .254    |         |    .1     |
        #  +-----------+         +-----------+
        #            10.40.0.0/24
        self.config_ip4(if0)
        system(f"ip address add {pg0.addr}/24 dev {pg0.name}")

    # The application's sockets are gbtcp's. No spaces in args:
    # start_process() splits the command on them
    def start_echo(self, *args):
        cmd = f"{sys.executable} {singleton.rootdir}/test/echo.py"
        proc = self.start_application(" ".join([cmd, *args]), True)
        # Before gbtcpd's
        self.addCleanup(self.stop_gbtcpd, proc)
        return proc

    def wait_listening(self, port, timeout=2):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for details in self.api.SocketDump(listening=True):
                if details.src_port == port:
                    return True
            time.sleep(0.1)
        return False

    @parameterized.expand([["client"], ["epoll-client"]])
    def test_connect(self, client):
        if0, pg0 = self.if0, self.if0.peer
        payload = b"to-linux"

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as so:
            so.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            so.settimeout(2)
            so.bind((pg0.addr, PORT))
            so.listen()

            proc = self.start_echo(client, pg0.addr, str(PORT),
                payload.decode())
            conn, addr = so.accept()
            with conn:
                conn.settimeout(2)
                data = recv_exact(conn, len(payload))
                conn.sendall(data)

        self.assertEqual(addr[0], if0.addr)
        self.assertEqual(data, payload)
        # Our close is the client's EOF
        self.assertEqual(wait_process(proc), 0, "Echo not received")

    @parameterized.expand([["server"], ["epoll-server"]])
    def test_accept(self, server):
        if0 = self.if0
        payload = b"from-linux"

        proc = self.start_echo(server, if0.addr, str(PORT))
        self.assertTrue(self.wait_listening(PORT), "Not listening")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as so:
            so.settimeout(2)
            so.connect((if0.addr, PORT))
            so.sendall(payload)
            data = recv_exact(so, len(payload))

        self.assertEqual(data, payload)
        # Our close is the server's EOF
        self.assertEqual(wait_process(proc), 0)
