"""Enable ``python -m proxy_check_cli`` execution."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
