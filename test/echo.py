#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-only

# An echo over TCP, run on gbtcp's sockets (LD_PRELOAD) by test_socket.py:
#   echo.py server <addr> <port>: echoes one connection back until EOF
#   echo.py client <addr> <port> <data>: exits 0 if <data> comes back
# epoll-server and epoll-client do the same on non-blocking sockets.
# The peer closes first: gbtcp has no shutdown(), and a FIN that close()
# queues is lost if the process exits before gbtcp polls again

import errno
import select
import socket
import sys

TIMEOUT = 2

def recv_all(so):
    data = b""
    while chunk := so.recv(1024):
        data += chunk
    return data

def server(addr, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as so:
        so.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        so.bind((addr, port))
        so.listen()
        conn, _ = so.accept()
        with conn:
            conn.settimeout(TIMEOUT)
            while data := conn.recv(1024):
                conn.sendall(data)
    return 0

def client(addr, port, data):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as so:
        so.settimeout(TIMEOUT)
        so.connect((addr, port))
        so.sendall(data)
        echoed = recv_all(so)
    if echoed != data:
        print(f"Echoed {echoed}, sent {data}")
        return 1
    return 0

# The listening and the accepted sockets in one epoll
def epoll_server(addr, port):
    with (socket.socket(socket.AF_INET, socket.SOCK_STREAM) as so,
          select.epoll() as ep):
        so.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        so.bind((addr, port))
        so.listen()
        so.setblocking(False)
        ep.register(so.fileno(), select.EPOLLIN)
        conn = None
        while True:
            events = ep.poll(TIMEOUT)
            if not events:
                print("epoll_wait() timed out")
                return 1
            for fd, _ in events:
                if fd == so.fileno():
                    conn, _ = so.accept()
                    conn.setblocking(False)
                    ep.register(conn.fileno(), select.EPOLLIN)
                    continue
                data = conn.recv(1024)
                if data:
                    conn.sendall(data)
                    continue
                ep.unregister(conn.fileno())
                conn.close()
                return 0

def epoll_client(addr, port, data):
    with (socket.socket(socket.AF_INET, socket.SOCK_STREAM) as so,
          select.epoll() as ep):
        so.setblocking(False)
        rc = so.connect_ex((addr, port))
        if rc not in [0, errno.EINPROGRESS]:
            print(f"connect() failed ({errno.errorcode[rc]})")
            return 1
        ep.register(so.fileno(), select.EPOLLOUT)
        if not ep.poll(TIMEOUT):
            print("Not connected")
            return 1
        rc = so.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if rc:
            print(f"Connect failed ({errno.errorcode[rc]})")
            return 1
        so.sendall(data)

        ep.modify(so.fileno(), select.EPOLLIN)
        echoed = b""
        while True:
            if not ep.poll(TIMEOUT):
                print("epoll_wait() timed out")
                return 1
            chunk = so.recv(1024)
            if not chunk:
                break
            echoed += chunk
    if echoed != data:
        print(f"Echoed {echoed}, sent {data}")
        return 1
    return 0

SERVERS = {"server": server, "epoll-server": epoll_server}
CLIENTS = {"client": client, "epoll-client": epoll_client}

def main():
    role, addr, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    if role in SERVERS:
        return SERVERS[role](addr, port)
    else:
        return CLIENTS[role](addr, port, sys.argv[4].encode())

if __name__ == "__main__":
    sys.exit(main())
