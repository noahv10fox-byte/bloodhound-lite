"""Allow ``python -m bloodhound_lite``."""

from __future__ import annotations

import sys

from bloodhound_lite.cli import main

if __name__ == "__main__":
    sys.exit(main())
