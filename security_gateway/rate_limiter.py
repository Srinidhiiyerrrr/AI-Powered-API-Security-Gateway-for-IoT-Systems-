import time
from collections import deque
from threading import Lock

BLOCK_LIMIT = 20
TIME_WINDOW = 10
request_counter = {}
_lock = Lock()
_last_prune = 0.0


def is_rate_limited(client_ip):
    """Bound the sliding window per IP and periodically release idle clients."""
    global _last_prune
    with _lock:
        now = time.monotonic()
        cutoff = now - TIME_WINDOW
        if _last_prune <= cutoff:
            for ip in list(request_counter):
                if request_counter[ip][-1] <= cutoff:
                    del request_counter[ip]
            _last_prune = now
        history = request_counter.setdefault(client_ip, deque(maxlen=BLOCK_LIMIT + 1))
        while history and history[0] <= cutoff:
            history.popleft()
        history.append(now)
        return len(history) > BLOCK_LIMIT
