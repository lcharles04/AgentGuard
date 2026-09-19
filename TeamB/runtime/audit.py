"""Minimal append-only JSONL log with a hash chain. Placeholder for the full audit trail."""
import hashlib
import json
import time


class AuditLog:
    def __init__(self, path):
        self.path = path
        self._prev = "0" * 64
        open(path, "w").close()

    def append(self, **event):
        event["ts"] = time.time()
        event["prev_hash"] = self._prev
        body = json.dumps(event, sort_keys=True)
        event["hash"] = hashlib.sha256(body.encode()).hexdigest()
        self._prev = event["hash"]
        with open(self.path, "a") as f:
            f.write(json.dumps(event, sort_keys=True) + "\n")
        return event
