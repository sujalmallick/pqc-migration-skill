"""Allow running the CLI with `python -m pqc_migration_cli`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
