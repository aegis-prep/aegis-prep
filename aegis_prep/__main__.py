"""Module entry point for `python -m aegis_prep`."""

from __future__ import annotations

import sys

from aegis_prep.cli import main

if __name__ == "__main__":
    sys.exit(main())
