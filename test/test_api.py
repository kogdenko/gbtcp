#!/usr/bin/python

import errno
import os
import socket
import struct
import time

from gbtcp.api import APIClient
from gbtcp.proto.gbtcp.kernel.api_pb2 import ApiEcho

from util import wait_process
from framework import Framework

class TestApi(Framework):
    def setUp(self):
        super().setUp()
        self.start_gbtcpd()

    def test_01_echo(self):
        data = "hello"
        rp = self.api.ApiEcho(data=data)
        self.assertEqual(rp.data, data)

    def test_02_dump(self):
        # Reply is bigger than connection buffer
        rp = self.api.ApiEchoDump(data='*' * 1024, n_details=1024)
        self.assertEqual(len(rp), 1024)

        # Empty details
        rp = self.api.ApiEchoDump(data='', n_details=10)
        self.assertEqual(len(rp), 10)

    def test_03_truncated_msg(self):
        sock = self.connect_to_gbtcpd()
        sock.settimeout(0.2)

        echo = ApiEcho()
        echo.data = "hello"
        data = echo.SerializeToString()

        rq = struct.pack('>IHH', len(data), APIClient.MSG_REQUEST, 0)
        sock.sendall(rq)
        with self.assertRaises(TimeoutError):
            sock.recv(4096)

        sock.sendall("ApiEcho".encode() + b'\x00')
        with self.assertRaises(TimeoutError):
            sock.recv(4096)

        sock.sendall(data)
        buf = sock.recv(4096)
        self.assertGreaterEqual(len(buf), 8)
        _, _, code = struct.unpack('>IHH', buf[0:8])
        self.assertEqual(code, 0)

    def test_04_cli(self):
        data = "AAAA"

        rp = self.api.CliCommandDump(input=f"test echo data {data} n 2")
        self.assertEqual(len(rp), 2)
        for i in range(0, 2):
            self.assertEqual(rp[i].output.strip(), data)

    def test_05_cli(self):
        data = "BBBB"
        n = 3
        res = self.cli(f"test echo data {data} n {n}")
        self.assertEqual(len(res), n)
        for i in range(0, n):
            self.assertEqual(res[i].strip(), data)

    def test_06_log_set(self):
        self.assertEqual(self.cli("log set name infra level err"), [])
        self.assertEqual(self.cli("log set name infra syslog-level debug"), [])
        self.assertEqual(
            self.cli("log set name infra level notice syslog-level notice"), [])
        self.assertEqual(
            self.cli("log set name infra ratelimit 10 ratelimit-interval 5"), [])
        self.assertEqual(self.cli("log set name infra ratelimit 0"), [])

        # A failed command says so in its output, not in the reply code
        self.assertEqual(self.cli("log set name infra"),
                         ["Error: " + os.strerror(errno.EINVAL)])
        self.assertEqual(self.cli("log set name infra ratelimit-interval 0"),
                         ["Error: " + os.strerror(errno.EINVAL)])
        self.assertEqual(self.cli("log set name nosuch level debug"),
                         ["Error: " + os.strerror(errno.ENOENT)])
