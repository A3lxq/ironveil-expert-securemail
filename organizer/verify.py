#!/usr/bin/env python3
"""
Organizer-side flag checker. Never commit real release-secret values.

Usage:
  RELEASE_SECRET=<deployment secret> python3 organizer/verify.py <flag_number> <submitted_flag>
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "flags"))
from generate_flags import flag_for  # noqa: E402

if __name__ == "__main__":
    secret = os.environ.get("RELEASE_SECRET")
    if not secret or len(sys.argv) != 3:
        print("usage: RELEASE_SECRET=... verify.py <n 1-10> <submitted_flag>", file=sys.stderr)
        sys.exit(2)
    n, submitted = int(sys.argv[1]), sys.argv[2].strip()
    expected = flag_for(n, secret)
    print("CORRECT" if submitted == expected else "INCORRECT")
    sys.exit(0 if submitted == expected else 1)
