"""
Known answers that name real hosts of Samuel's private live captures (hostel addresses, remote servers).
They live in data/live/known_answers.json next to the captures (private, never published) - the code only
holds the keys. Without the file every value is None; the self-tests that need these captures are then
reported as SKIP by tests/run_all.py.
"""

import json

from data_processing.data_loader import PROJECT_ROOT

PATH = PROJECT_ROOT / "data" / "live" / "known_answers.json"


def known(key):
    try:
        return json.loads(PATH.read_text()).get(key)
    except (OSError, ValueError):
        return None
