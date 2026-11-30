"""Central logging setup.

Diagnostics go to stderr via :mod:`logging`; actual results (scan tables, JSON)
are written to stdout so they can be piped into other tools.
"""

from __future__ import annotations

import logging
import sys

LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"


def verbosity_to_level(verbose: int, quiet: bool) -> int:
    """Map ``-v``/``-q`` command line flags to a logging level."""
    if quiet:
        return logging.WARNING
    if verbose >= 1:
        return logging.DEBUG
    return logging.INFO


def setup_logging(level: int = logging.INFO) -> None:
    """Configure the root logger once for the whole application."""
    logging.basicConfig(level=level, format=LOG_FORMAT, stream=sys.stderr, force=True)
