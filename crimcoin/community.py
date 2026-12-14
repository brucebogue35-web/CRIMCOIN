"""Dashboard views and GitHub download counts (display only, never touches the chain)."""

import hashlib
import ipaddress
import json
import os
import threading
import urllib.request

RELEASES_URL = "https://api.github.com/repos/brucebogue35-web/CRIMCOIN/releases?per_page=100"
GITHUB_EVERY = 600          # seconds; GitHub allows 60 unsigned requests an hour
MAX_VISITORS = 50000


def count_downloads(releases):
    """Total downloads of the files attached to all releases."""
    return sum(a.get("download_count", 0) for r in releases for a in r.get("assets", []))


def is_outsider(ip):
    """True for a visitor from the internet (not this PC or the home network)."""
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


class Community:
    def __init__(self, data_dir, log=print):
        self.path = os.path.join(data_dir, "dashboard_views.json")
        self.log = log
        self.lock = threading.Lock()
        self.views = 0
        self.visitors = set()          # short fingerprints, so no IP addresses are stored
        self.downloads = None          # None until GitHub has answered once
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            self.views, self.visitors = int(d["views"]), set(d["visitors"])
            self.downloads = d.get("downloads")
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def _save(self):
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"views": self.views, "visitors": sorted(self.visitors),
                           "downloads": self.downloads}, f)
            os.replace(tmp, self.path)
        except OSError as e:
            self.log(f"[views] could not save: {e}")

    def view(self, ip):
        """Count one opening of the dashboard page by someone outside your network."""
        if not is_outsider(ip):
            return
        with self.lock:
            self.views += 1
            if len(self.visitors) < MAX_VISITORS:
                self.visitors.add(hashlib.sha256(ip.encode()).hexdigest()[:16])
            self._save()

    def refresh_downloads(self):
        req = urllib.request.Request(RELEASES_URL, headers={"User-Agent": "CrimCoin-dashboard",
                                                            "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            total = count_downloads(json.loads(r.read(2_000_000)))
        with self.lock:
            self.downloads = total
            self._save()

    def run(self, stop):
        while not stop.is_set():
            try:
                self.refresh_downloads()
            except Exception as e:          # offline or rate limited: keep the last number
                self.log(f"[github] download count not updated: {e}")
            stop.wait(GITHUB_EVERY)

    def stats(self):
        with self.lock:
            return {"views": self.views, "visitors": len(self.visitors), "downloads": self.downloads}
