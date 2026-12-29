# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Gunicorn's entry point on the main server (service funhau5-midway).

Logs go to stderr, which systemd appends to /var/log/funhau5/midway.log.
"""

import logging
import time

from . import create_app

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logging.Formatter.converter = time.gmtime

app = create_app()
