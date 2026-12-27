#!/usr/bin/python3
# SPDX-License-Identifier: LGPL-2.1-only

# Drives the TRex server (t-rex-64 -i --astf) for the trex tester, see
# application.trex: HTTP clients, a connection for each request, in a closed
# loop as con-gen: `--concurrency` connections at a time, a new one as one
# closes. The server sets the rate, `--rate` only caps it. An open loop (a
# rate whatever the server takes) overloads the server, and TRex counts a
# connection at the handshake: the host's stack completes them in its accept
# queue while the application lags. A process of its own: TRex's client brings
# its own scapy and zmq, they would clash with the test's.
#
# Prints READY once the traffic runs, then reads commands on stdin:
#   stats - prints `STATS <json>`: monotonic time, the port's packets and
#           bytes, the client's counters (tcps_connects, ...)
#   stop  - stops the traffic, prints STOPPED and exits

import argparse
import json
import os
import re
import sys
import time

def parse_range(s):
    first, last = s.split("-")
    return [first, last]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trex", required=True, help="TRex directory")
    ap.add_argument("--concurrency", type=int, required=True,
        help="Connections at a time")
    # Above any server: the concurrency limits
    ap.add_argument("--rate", type=int, default=10000000,
        help="Connections per second at most")
    ap.add_argument("--close", choices=["fin", "rst", "peer"], default="rst",
        help="After the response: reset, close, or close once the server "
        "has (default: reset)")
    ap.add_argument("--clients", type=parse_range, required=True,
        metavar="first-last")
    ap.add_argument("--servers", type=parse_range, required=True,
        metavar="first-last")
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--timeout", type=int, default=60,
        help="Seconds to wait for the TRex server")
    args = ap.parse_args()

    sys.path.insert(0, os.path.join(args.trex,
        "automation/trex_control_plane/interactive"))
    from trex.astf.api import (ASTFClient, ASTFProfile, ASTFProgram,
        ASTFIPGen, ASTFIPGenGlobal, ASTFIPGenDist, ASTFTemplate,
        ASTFTCPClientTemplate, ASTFTCPServerTemplate, ASTFAssociationRule)

    # The client is done once the response comes: the status line, `HTTP/1.x
    # 200`, the responses fit a segment
    req = (f"GET / HTTP/1.1\r\nHost: {args.servers[0]}\r\n"
        "Connection: close\r\n\r\n").encode()
    client = ASTFProgram()
    client.send(req)
    client.recv(len("HTTP/1.1 200"))
    # TRex's TIME_WAIT is a 500 ms tick: a closing client holds its flow, and
    # its place in the loop, that long: 2 connections a second a place. A
    # reset frees it at once. Waiting for the server's close: gbtcp's never
    # comes (bugs.txt)
    if args.close == "rst":
        client.reset()
    elif args.close == "peer":
        client.wait_for_peer_close()
    # The second port is a dummy: never runs, but a template needs it
    server = ASTFProgram()
    server.recv(len(req))
    server.send(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

    ip_gen = ASTFIPGen(glob=ASTFIPGenGlobal(ip_offset="0.0.0.1"),
        dist_client=ASTFIPGenDist(ip_range=args.clients, distribution="seq"),
        dist_server=ASTFIPGenDist(ip_range=args.servers, distribution="seq"))
    profile = ASTFProfile(default_ip_gen=ip_gen,
        templates=ASTFTemplate(
            # limit: the flows a template opens, cont: a closed flow gives its
            # place back. TRex splits the limit among its threads
            client_template=ASTFTCPClientTemplate(program=client,
                ip_gen=ip_gen, port=args.port, cps=1,
                limit=args.concurrency, cont=True),
            server_template=ASTFTCPServerTemplate(program=server,
                assoc=ASTFAssociationRule(port=args.port))))

    # The server is up a while after t-rex-64 starts
    c = ASTFClient(server="127.0.0.1")
    deadline = time.monotonic() + args.timeout
    while True:
        try:
            c.connect()
            break
        except Exception:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)

    try:
        c.reset()
        c.load_profile(profile)
        c.clear_stats()
        c.start(mult=args.rate, nc=True)
        print("READY", flush=True)

        for line in sys.stdin:
            cmd = line.strip()
            if cmd == "stats":
                stats = c.get_stats()
                port = stats[0]
                traffic = c.get_traffic_stats(skip_zero=False)
                res = {
                    "time": time.monotonic(),
                    "opackets": port["opackets"],
                    "ipackets": port["ipackets"],
                    "obytes": port["obytes"],
                    "ibytes": port["ibytes"],
                    # Without the section headers (`TCP`, `-`, ...)
                    "client": {name: int(value) for name, value in
                        traffic["client"].items()
                        if re.fullmatch("[a-z][a-z0-9_]*", name) and
                            isinstance(value, (int, float))},
                }
                print("STATS " + json.dumps(res), flush=True)
            elif cmd == "stop":
                break
        c.stop()
    finally:
        c.disconnect()
    print("STOPPED", flush=True)

if __name__ == "__main__":
    sys.exit(main())
