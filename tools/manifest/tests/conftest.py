# SPDX-License-Identifier: BUSL-1.1
import sys
from pathlib import Path

# Make `import manifest`, `import gen_dashboard`, `import check_agents` work when running
# pytest from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
