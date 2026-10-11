#!/data/data/com.termux/files/usr/bin/env python3
"""SentinelLog Mini executable runner."""

import os
import sys

# Ensure local package is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sentinellog.cli import main

if __name__ == "__main__":
    sys.exit(main())
