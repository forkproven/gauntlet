#!/usr/bin/env python3
"""Probe the Bittensor testnet through the proxy route and print the
GAUNTLET wallet balances. Read-only: no transactions.

    GAUNTLET_VIA_PROXY=1 .venv/bin/python scripts/testnet_probe.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gauntlet.netfix import apply_proxy_route

WALLET_PATH = os.path.join(os.path.dirname(__file__), "..", "keys")


def main() -> None:
    if not apply_proxy_route():
        raise SystemExit("proxy route failed to initialise")
    import time
    time.sleep(1)  # let the relay bind
    import bittensor as bt

    st = bt.Subtensor(network="test")
    print("testnet block:", st.block)
    wallet = bt.Wallet(name="gauntlet", path=os.path.normpath(WALLET_PATH))
    print("coldkey:", wallet.coldkey.ss58_address,
          "balance:", st.get_balance(wallet.coldkey.ss58_address))
    for hk in ("owner", "miner1", "validator1"):
        w = bt.Wallet(name="gauntlet", hotkey=hk,
                      path=os.path.normpath(WALLET_PATH))
        print(f"hotkey {hk}:", w.hotkey.ss58_address,
              "balance:", st.get_balance(w.hotkey.ss58_address))


if __name__ == "__main__":
    main()
