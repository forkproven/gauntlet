#!/usr/bin/env python3
"""Create the GAUNTLET testnet wallet + hotkeys (testnet only).

Keys are written by the Bittensor SDK to --wallet-path with the SDK's own
encryption prompts handled non-interactively ONLY for mnemonic generation;
the mnemonic itself is stored by the SDK in the wallet's keyfiles, never
printed by this script. Run it yourself and back up the coldkey mnemonic
the SDK shows you once, offline.

    python scripts/make_keys.py
"""

from __future__ import annotations

import argparse
import os
import stat
import sys


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wallet-path",
                    default=os.path.join(os.path.dirname(__file__),
                                         "..", "keys"))
    ap.add_argument("--wallet-name", default="gauntlet")
    ap.add_argument("--hotkeys", default="miner1,validator1,owner")
    args = ap.parse_args()

    import bittensor as bt

    path = os.path.normpath(args.wallet_path)
    os.makedirs(path, exist_ok=True)
    os.chmod(path, 0o600)
    wallet = bt.Wallet(name=args.wallet_name, path=path)
    wallet.create_if_non_existent(coldkey_use_password=False,
                                  hotkey_use_password=False,
                                  overwrite=False)
    for hk in args.hotkeys.split(","):
        hk = hk.strip()
        if not hk:
            continue
        w = bt.Wallet(name=args.wallet_name, hotkey=hk, path=path)
        w.create_if_non_existent(coldkey_use_password=False,
                                 hotkey_use_password=False,
                                 overwrite=False)
        print(f"hotkey {hk}: {w.hotkey.ss58_address}")
    print(f"coldkey: {wallet.coldkey.ss58_address}")
    for root, _dirs, files in os.walk(path):
        for fn in files:
            os.chmod(os.path.join(root, fn), 0o600)
    print(f"wallet files under {path} (chmod 600)")


if __name__ == "__main__":
    main()
