"""Fresh process per gym. Compare deterministic payloads, excluding host clocks."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

from gym import HERE

jobs = {
    "frontier": "frontier",
    "leases": "leases",
    "recovery": "recovery",
    "batch": "batches historical",
    "restricted": "restricted",
    "live": "live",
    "variants": "variants",
    "gym": "samples",
}
if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(os.getenv("OUT", tmp)).resolve()
        assert out != (HERE / "results").resolve()
        for job in sys.argv[1:] or jobs:
            print("Replaying", job, flush=True)
            subprocess.run(
                [sys.executable, "-B", job + ".py"],
                cwd=HERE,
                check=True,
                env=dict(os.environ, OUT=str(out)),
            )
            for name in jobs[job].split():
                file = name + ".json"
                assert (out / file).read_bytes() == (
                    HERE / "results" / file
                ).read_bytes(), name
                print("byte-identical", file, flush=True)
