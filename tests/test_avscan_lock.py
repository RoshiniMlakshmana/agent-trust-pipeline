"""The ClamAV/YARA step runs one at a time (threads and processes): the ~1 GB ClamAV database is never loaded twice."""
import threading
import time

from scanners import avscan
from scanners.runner import ToolRun
from scoring import load_rubric
from tests.test_malware_signatures import doc
import json

RUBRIC = load_rubric()


def test_two_concurrent_av_steps_never_overlap(tmp_path, monkeypatch):
    monkeypatch.setenv("ATP_AV_LOCK", str(tmp_path / "av.lock"))
    live, peak = [0], [0]
    guard = threading.Lock()

    def slow(argv, target, timeout, **kw):
        with guard:
            live[0] += 1
            peak[0] = max(peak[0], live[0])
        time.sleep(0.3)
        with guard:
            live[0] -= 1
        return ToolRun(0, json.dumps(doc()), "")

    ts = [threading.Thread(target=lambda: avscan.run("/x", scan_fn=slow, rubric=RUBRIC)) for _ in range(3)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert peak[0] == 1


def test_the_lock_is_released_when_the_scan_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("ATP_AV_LOCK", str(tmp_path / "av.lock"))

    def boom(*a, **k):
        raise RuntimeError("x")

    try:
        avscan.run("/x", scan_fn=boom, rubric=RUBRIC)
    except RuntimeError:
        pass
    assert avscan.run("/x", scan_fn=lambda *a, **k: ToolRun(0, json.dumps(doc()), ""), rubric=RUBRIC).not_evaluated == []
