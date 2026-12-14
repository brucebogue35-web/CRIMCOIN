"""Protection for the node's web API against abuse from the internet.

* request bodies are size-capped and slow clients are timed out (no memory or thread exhaustion)
* every IP address has a speed limit, with a stricter one for anything that makes the node work
* IPs that keep sending invalid blocks / transactions are blocked for a while
* only a limited number of requests are handled at once
* peers can only be added if they are real public nodes of the SAME network (checked first), so
  nobody can make the node call your router, your other programs, or a flood of fake addresses
This PC (127.0.0.1) is never limited or blocked.
"""

import collections
import ipaddress
import socket
import threading
import time
from urllib.parse import urlparse

MAX_BODY = 4 * 1024 * 1024          # bytes in one request (a full block is far smaller)
MAX_RESPONSE = 64 * 1024 * 1024     # bytes read from another node in one reply
SOCKET_TIMEOUT = 20                 # seconds a client may take to send its request
MAX_INFLIGHT = 96                   # requests handled at the same time
MAX_PEERS = 64
RATE = 25.0                         # requests per second per IP (bucket refills at this speed)
BURST = 120
HEAVY_RATE = 3.0                    # block / transaction / template / peer requests per second per IP
HEAVY_BURST = 30
STRIKES_TO_BLOCK = 25               # invalid blocks or transactions before an IP is blocked
STRIKE_WINDOW = 600
BLOCK_SECONDS = 1800

LOCAL = ("127.0.0.1", "::1", "::ffff:127.0.0.1")


class Guard:
    def __init__(self, log=print):
        self.log = log
        self.lock = threading.Lock()
        self.buckets = {}                         # (ip, heavy) -> [tokens, last time]
        self.strikes = collections.defaultdict(collections.deque)
        self.blocked = {}                         # ip -> until
        self.inflight = threading.BoundedSemaphore(MAX_INFLIGHT)

    @staticmethod
    def is_local(ip):
        return ip in LOCAL

    def blocked_now(self, ip):
        if self.is_local(ip):
            return False
        until = self.blocked.get(ip)
        if until and until > time.time():
            return True
        if until:
            with self.lock:
                self.blocked.pop(ip, None)
        return False

    def allow(self, ip, heavy=False):
        """Token bucket per IP. False = too fast, the request should be refused (HTTP 429)."""
        if self.is_local(ip):
            return True
        rate, burst = (HEAVY_RATE, HEAVY_BURST) if heavy else (RATE, BURST)
        now = time.monotonic()
        with self.lock:
            if len(self.buckets) > 20000:
                self.buckets = {k: v for k, v in self.buckets.items() if now - v[1] < 60}
            tokens, last = self.buckets.get((ip, heavy), (burst, now))
            tokens = min(burst, tokens + (now - last) * rate)
            if tokens < 1:
                self.buckets[(ip, heavy)] = [tokens, now]
                return False
            self.buckets[(ip, heavy)] = [tokens - 1, now]
            return True

    def strike(self, ip, why):
        """An invalid block or transaction. Too many and the IP is blocked for a while."""
        if self.is_local(ip):
            return
        now = time.time()
        with self.lock:
            q = self.strikes[ip]
            q.append(now)
            while q and now - q[0] > STRIKE_WINDOW:
                q.popleft()
            if len(self.strikes) > 20000:
                self.strikes.clear()
            hit = len(q) >= STRIKES_TO_BLOCK and ip not in self.blocked
            if hit:
                self.blocked[ip] = now + BLOCK_SECONDS
                q.clear()
        if hit:
            self.log(f"[guard] {ip} blocked for {BLOCK_SECONDS // 60} minutes: kept sending invalid data ({why})")


def public_peer_url(url):
    """The URL if it is a usable http(s) peer address that points at the public internet; else ''.
    Private, loopback, link-local and other special addresses are refused (anti-SSRF)."""
    url = str(url or "").strip().rstrip("/")
    try:
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
            return ""
        if len(url) > 200 or (u.path not in ("", "/")) or u.query or u.fragment:
            return ""
        port = u.port or (443 if u.scheme == "https" else 80)
        infos = socket.getaddrinfo(u.hostname, port, proto=socket.IPPROTO_TCP)
    except (ValueError, OSError, UnicodeError):
        return ""
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
                or ip.is_unspecified or getattr(ip, "is_site_local", False)):
            return ""
    return url


def read_limited(resp, limit=MAX_RESPONSE):
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError("reply from the other node is too large")
    return data
