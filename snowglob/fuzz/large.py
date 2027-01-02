#!/usr/bin/env python3
"""Good inputs that are too large for the repository: large.py DIR writes them there, each named after its target.

Each of them once ended its target, whose limits of memory or entries were below what good input takes."""
import io
import json
import sys
import tarfile
from pathlib import Path

d = Path(sys.argv[1])
d.mkdir()
short = {"separators": (",", ":")}
(d / "edge_json.array").write_text(json.dumps([0] * 32000, **short))
(d / "edge_json.objects").write_text(json.dumps([{"": 0}] * 9000, **short))
(d / "mold_manifest.cmd").write_text(json.dumps({"config": {"Cmd": [""] * 21000}}, **short))
(d / "mold_manifest.ports").write_text(json.dumps({"config": {"ExposedPorts": {"1-65535": {}}}}, **short))
(d / "net_policy.rules").write_text(json.dumps({"allow": [{"host": "a"}] * 5000}, **short))
b = io.BytesIO()
with tarfile.open(fileobj=b, mode="w", format=tarfile.USTAR_FORMAT) as t:
    for _ in range(1100):
        t.addfile(tarfile.TarInfo("a"))
(d / "mold_tar.entries").write_bytes(b.getvalue())
(d / "seal_decode.segments").write_bytes(bytes(range(256)) * 1024)
