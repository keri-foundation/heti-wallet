"""Terminal entry point; the browser never handles a lockbox passcode."""
import argparse
import getpass
import json
import os
import secrets
import sys

import uvicorn
from heti.anchored.produce import Lockbox
from bakobo.errors import BakoboError

from .app import create_app
from .holder import Holder
from .errors import WalletError

ARGUMENT_ERROR = "e.input.format.wallet-arguments.f"
STARTUP_ERROR = "e.self.unknown.wallet-startup.f"
BRANDING_ERROR = "e.input.format.wallet-branding-file.f"


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, f"{ARGUMENT_ERROR}: Supply a lockbox path, --witnessless, and a port from 1 to 65535. Correct the arguments before retrying.\n")


def main(argv=None):
    """Hold one lockbox open until the single loopback server stops."""
    parser = _Parser(description="Run the local witnessless demonstration wallet.")
    parser.add_argument("--lockbox", required=True)
    parser.add_argument("--create", action="store_true")
    parser.add_argument("--witnessless", required=True, action="store_true")
    parser.add_argument("--port", type=int, default=7433)
    parser.add_argument("--branding")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("port")
    try:
        branding = None
        if args.branding:
            try:
                with open(args.branding, "rb") as source:
                    raw = source.read(4097)
            except OSError:
                raise WalletError(BRANDING_ERROR, "The branding file could not be read.") from None
            if len(raw) > 4096:
                raise WalletError(BRANDING_ERROR, "Branding exceeds the size limit.")
            try:
                branding = json.loads(raw)
            except (ValueError, UnicodeError):
                raise WalletError(BRANDING_ERROR, "Branding must be valid JSON.") from None
            if not isinstance(branding, dict):
                raise WalletError(BRANDING_ERROR, "Branding must be an object.")
        passcode = os.environ.get("HETI_WALLET_PASSCODE") or getpass.getpass("Lockbox passcode: ")
        open_box = Lockbox.create if args.create else Lockbox.open
        with open_box(path=args.lockbox, passcode=passcode) as box:
            code = secrets.token_urlsafe(32)
            app = create_app(Holder(box), port=args.port, pairing_code=code, branding=branding)
            print(f"Wallet: http://127.0.0.1:{args.port}\nPairing code: {code}", flush=True)
            uvicorn.run(app, host="127.0.0.1", port=args.port, access_log=False, log_level="critical")
    except (BakoboError, WalletError) as error:
        guidance = "Retrying may help." if error.code.endswith(".r") else "Correct the configuration before retrying."
        print(f"{error.code}: The wallet operation was refused. Check the lockbox, passcode, and branding. {guidance}", file=sys.stderr)
        return 1
    except Exception:
        print(f"{STARTUP_ERROR}: An unexpected failure stopped the wallet. Retrying unchanged is not recommended; inspect the local configuration and report this code. Private exception details were suppressed.", file=sys.stderr)
        return 1
    return 0
