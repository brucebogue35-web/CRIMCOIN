"""Connected-node tracking for CRIM COIN.

A node counts another node as CONNECTED when, within the last CONNECTED_WINDOW seconds,
  * this node reached it successfully (outbound: we sync from it), or
  * it reached this node (inbound: it syncs from us; it identifies itself with headers).
Each node has a random node ID (saved in its data folder) so a peer that is both inbound
and outbound is counted once.

Every few seconds the list is written to the node's data folder:
  data/<network>/connected_nodes.json   (for programs)
  data/<network>/connected_nodes.txt    (easy to read)
"""

import json
import os
import re
import secrets
import threading
import time

from . import params

CONNECTED_WINDOW = 60            # seconds since last successful contact
MAX_INBOUND = 500                # cap on remembered inbound nodes (oldest are dropped)
_ID = re.compile(r"^[0-9a-f]{8,32}$")


def _clean_url(u):
    u = str(u or "").strip()
    return u[:200] if re.match(r"^https?://[\w.\-:\[\]]+(/[\w.\-/]*)?$", u) else ""


class PeerTracker:
    def __init__(self, data_dir, log=print):
        self.data_dir = data_dir
        self.log = log
        self.lock = threading.Lock()
        self.outbound = {}       # url -> status
        self.inbound = {}        # node_id -> status
        self.node_id = self._load_id()

    def _load_id(self):
        path = os.path.join(self.data_dir, "node_id")
        try:
            with open(path, "r", encoding="utf-8") as f:
                nid = f.read().strip()
            if _ID.match(nid):
                return nid
        except OSError:
            pass
        nid = secrets.token_hex(8)
        try:
            os.makedirs(self.data_dir, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(nid)
        except OSError:
            pass
        return nid

    def headers(self, height, public_url):
        """Headers this node sends so peers know who is connecting."""
        return {"X-Crim-Node-Id": self.node_id, "X-Crim-Node-Url": public_url or "",
                "X-Crim-Height": str(int(height)), "X-Crim-Version": params.VERSION}

    # ---------------------------------------------------------------- recording
    def outbound_ok(self, url, info):
        nid = str(info.get("node_id", ""))
        if nid == self.node_id:               # the seed address turned out to be this node itself
            return
        with self.lock:
            self.outbound[url] = {"url": url, "node_id": nid if _ID.match(nid) else "",
                                  "height": int(info.get("height", 0)),
                                  "version": str(info.get("version", ""))[:16],
                                  "last_ok": time.time(), "error": ""}

    def outbound_fail(self, url, err):
        with self.lock:
            st = self.outbound.setdefault(url, {"url": url, "node_id": "", "height": None,
                                                "version": "", "last_ok": 0})
            st["error"] = str(err)[:120]
            st["last_error"] = time.time()

    def inbound_seen(self, headers, ip):
        nid = str(headers.get("X-Crim-Node-Id", "")).strip().lower()
        if not _ID.match(nid) or nid == self.node_id:
            return
        try:
            height = int(headers.get("X-Crim-Height", ""))
        except ValueError:
            height = None
        with self.lock:
            self.inbound[nid] = {"node_id": nid, "ip": str(ip)[:64],
                                 "url": _clean_url(headers.get("X-Crim-Node-Url")),
                                 "height": height,
                                 "version": str(headers.get("X-Crim-Version", ""))[:16],
                                 "last_seen": time.time()}
            if len(self.inbound) > MAX_INBOUND:
                oldest = min(self.inbound.values(), key=lambda s: s["last_seen"])
                self.inbound.pop(oldest["node_id"], None)

    # ---------------------------------------------------------------- reporting
    def connected(self, now=None):
        now = now or time.time()
        merged = {}
        with self.lock:
            out = [dict(s) for s in self.outbound.values()]
            inn = [dict(s) for s in self.inbound.values()]
        for s in out:
            if now - s.get("last_ok", 0) <= CONNECTED_WINDOW:
                key = s["node_id"] or "url:" + s["url"]
                merged[key] = {"node_id": s["node_id"], "address": s["url"], "ip": "",
                               "direction": "outbound", "height": s["height"],
                               "version": s["version"], "last_seen": s["last_ok"]}
        for s in inn:
            if now - s["last_seen"] <= CONNECTED_WINDOW:
                m = merged.get(s["node_id"])
                if m:
                    m["direction"] = "both"
                    m["ip"] = s["ip"]
                    h_in = s["height"]
                    if s["last_seen"] > m["last_seen"]:
                        m.update(last_seen=s["last_seen"], height=h_in if h_in is not None else m["height"])
                    elif s["last_seen"] == m["last_seen"] and h_in is not None:
                        # same clock tick (Windows' clock only moves every ~15 ms): keep the higher height
                        m["height"] = max(h_in, m["height"] if m["height"] is not None else h_in)
                else:
                    merged[s["node_id"]] = {"node_id": s["node_id"], "address": s["url"],
                                            "ip": s["ip"], "direction": "inbound",
                                            "height": s["height"], "version": s["version"],
                                            "last_seen": s["last_seen"]}
        rows = sorted(merged.values(), key=lambda r: -r["last_seen"])
        for r in rows:
            r["seconds_ago"] = int(now - r["last_seen"])
        return rows

    def snapshot(self, known_peers, show_ips=True):
        rows = self.connected()
        if not show_ips:                         # public visitors don't see inbound IP addresses
            for r in rows:
                r["ip"] = ""
        with self.lock:
            known = [{"url": u, "reachable": time.time() - s.get("last_ok", 0) <= CONNECTED_WINDOW,
                      "error": s.get("error", "")} for u, s in sorted(self.outbound.items())]
        for u in sorted(known_peers):
            if u not in {k["url"] for k in known}:
                known.append({"url": u, "reachable": False, "error": "not contacted yet"})
        return {"updated": int(time.time()), "node_id": self.node_id,
                "connected_count": len(rows), "connected": rows,
                "known_peers_count": len(known), "known_peers": known,
                "connected_window_seconds": CONNECTED_WINDOW}

    def write_files(self, known_peers, network):
        snap = self.snapshot(known_peers)
        os.makedirs(self.data_dir, exist_ok=True)
        jpath = os.path.join(self.data_dir, "connected_nodes.json")
        tmp = jpath + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(dict(snap, network=network), f, indent=2)
        os.replace(tmp, jpath)
        lines = [f"CRIM COIN connected nodes ({network})",
                 f"Updated : {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(snap['updated']))}",
                 f"This node ID : {snap['node_id']}",
                 f"Connected nodes : {snap['connected_count']}   (contact within the last "
                 f"{CONNECTED_WINDOW} seconds)", ""]
        if snap["connected"]:
            lines.append(f"{'NODE ID':<18}{'DIRECTION':<11}{'HEIGHT':>8}  {'LAST SEEN':<10}ADDRESS")
            for r in snap["connected"]:
                addr = r["address"] or r["ip"] or "-"
                if r["address"] and r["ip"]:
                    addr = f"{r['address']}  ({r['ip']})"
                h = "-" if r["height"] is None else str(r["height"])
                lines.append(f"{(r['node_id'] or '-'):<18}{r['direction']:<11}{h:>8}  "
                             f"{str(r['seconds_ago']) + 's ago':<10}{addr}")
        else:
            lines.append("No other nodes connected right now.")
        lines += ["", f"Known peers : {snap['known_peers_count']}"]
        for k in snap["known_peers"]:
            lines.append(f"  {'reachable  ' if k['reachable'] else 'unreachable'}  {k['url']}"
                         + (f"   ({k['error']})" if k["error"] and not k["reachable"] else ""))
        tpath = os.path.join(self.data_dir, "connected_nodes.txt")
        with open(tpath + ".tmp", "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tpath + ".tmp", tpath)
        return snap
