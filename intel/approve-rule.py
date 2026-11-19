"""Lets `python -m intel.approve-rule <id>` work: the real code is intel/approve_rule.py."""
import sys

from intel.approve_rule import main

if __name__ == "__main__":
    sys.exit(main())
