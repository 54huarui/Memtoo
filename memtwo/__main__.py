"""CLI entrypoint (`python -m memtwo ...`)."""

import multiprocessing
import sys

from memtwo.cli import main

if __name__ == "__main__":
    if getattr(sys, "frozen", False):
        multiprocessing.freeze_support()
    main()
