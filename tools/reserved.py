"""Routers whose installed system must not start, because it writes to the storage."""
import sys

INSTALLED_SYSTEM_STAYS_OFF = ("a",)
WHY = ("router {} may not be used for now: after any reset, also a crash, U-Boot could start the "
       "installed system, which writes to the eMMC. Nothing prevents that reliably yet.")


def refuse(router):
    """End the program if it would use such a router."""
    if router in INSTALLED_SYSTEM_STAYS_OFF:
        print(WHY.format(router), file=sys.stderr)
        sys.exit(2)
