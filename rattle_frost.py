#!/usr/bin/env python3
# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Run rattle-frost from a checkout: python3 rattle_frost.py COMMAND ..."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from rfrost.cli import EXIT_WIDER, main  # noqa: E402,F401
from rfrost.core import EffectParser, Universe, build_manifest, load_rows  # noqa: E402,F401

if __name__ == "__main__":
    sys.exit(main())
