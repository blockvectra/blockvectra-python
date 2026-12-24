"""Support running the CLI via `python -m blockvectra`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
