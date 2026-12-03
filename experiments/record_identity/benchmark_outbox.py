import json
from pathlib import Path
import tempfile
from time import perf_counter

from model import Change
from outbox import Outbox

with tempfile.TemporaryDirectory() as directory:
    path = Path(directory) / "test.db"
    client = Outbox(path)
    started = perf_counter()
    for i in range(10_000):
        label = str(i)
        client.apply("vault", "device", label, Change(label, None, "create", b"x" * 256))
    insert = perf_counter() - started
    assert client.usage() == (10_000, 2_560_000)
    count = 0
    peak = path.stat().st_size
    started = perf_counter()
    while rows := client.pending("vault", "device", 200):
        client.acknowledge("vault", "device", [(row[0], row[2]) for row in rows])
        count += len(rows)
    drain = perf_counter() - started
    assert count == 10_000 and client.usage() == (0, 0)
    print(json.dumps({"operations": count, "insert_s": round(insert, 3), "drain_s": round(drain, 3),
                      "queued_payload_bytes": 2_560_000, "file_bytes_before_ack": peak,
                      "file_bytes_after_ack": path.stat().st_size}))
    client.close()
