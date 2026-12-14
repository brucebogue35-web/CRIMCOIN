"""Non-blocking console log.

Mining and the node never write to the console directly. Messages go into a
queue and a background thread prints them. If the console window is frozen
(QuickEdit selection, a paused or minimised terminal, a slow remote desktop),
only the printing thread waits. Mining and the node keep running at full
speed. If the queue fills up, the oldest-style overflow is simply dropped.
"""

import queue
import sys
import threading
import time


class NonBlockingLog:
    def __init__(self, writer=None, maxsize=2000):
        self.q = queue.Queue(maxsize=maxsize)
        self.writer = writer or self._print
        self.dropped = 0
        threading.Thread(target=self._pump, name="crim-log", daemon=True).start()

    @staticmethod
    def _print(msg):
        print(msg, flush=True)

    def __call__(self, msg):
        try:
            self.q.put_nowait(f"{time.strftime('%H:%M:%S')} {msg}")
        except queue.Full:
            self.dropped += 1

    def _pump(self):
        while True:
            msg = self.q.get()
            try:
                if self.dropped:
                    n, self.dropped = self.dropped, 0
                    self.writer(f"... {n} log line(s) skipped while the console was busy")
                self.writer(msg)
            except Exception:
                pass

    def flush(self, timeout=2.0):
        end = time.time() + timeout
        while not self.q.empty() and time.time() < end:
            time.sleep(0.02)


def make_log(path=None):
    """Console log; with a path, every line is also added to that file (so it can be read later)."""
    if not path:
        return NonBlockingLog() if sys.stdout else (lambda m: None)

    def write(msg):
        if sys.stdout:
            print(msg, flush=True)
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(msg + "\n")
        except OSError:
            pass
    return NonBlockingLog(write)
