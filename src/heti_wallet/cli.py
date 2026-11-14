"""Terminal entry point; the browser never handles a lockbox passcode."""
import argparse
import getpass
import json
import os
import re
import secrets
import sys
from urllib.parse import urlsplit

import fiki
import uvicorn
from heti.anchored.produce import Lockbox
from bakobo.errors import BakoboError

from .app import canonical_aid, create_app
from .holder import Holder
from .errors import WalletError

ARGUMENT_ERROR = "e.input.format.wallet-arguments.f"
STARTUP_ERROR = "e.self.unknown.wallet-startup.f"
BRANDING_ERROR = "e.input.format.wallet-branding-file.f"


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, f"{ARGUMENT_ERROR}: Supply a lockbox path, either --witnessless or witness OOBIs with --toad, a port from 1 to 65535, each --trust-verifier as AID=name or AID=name=OOBI, any --operator as a bare Ed25519 AID, each --allow-host as NAME.localhost:PORT, and each --issuer-name as AID=name, once per AID. Correct the arguments before retrying.\n")


def main(argv=None):
    """Hold one lockbox open until the single loopback server stops."""
    parser = _Parser(description="Run the local demonstration wallet.")
    parser.add_argument("--lockbox", required=True)
    parser.add_argument("--create", action="store_true")
    parser.add_argument("--witnessless", action="store_true")
    parser.add_argument("--witness", action="append", default=[])
    parser.add_argument("--toad", type=int)
    parser.add_argument("--port", type=int, default=7433)
    parser.add_argument("--branding")
    # @79df3rjz: the verifiers whose signed requests this wallet answers, as AID=display name.
    parser.add_argument("--trust-verifier", action="append", default=[])
    # @5wy9hskl: one more controller, a bare Ed25519 AID, accepted from startup beside the page.
    parser.add_argument("--operator")
    # @3pyv09gt: NAME.localhost:PORT authorities accepted beside the loopback ones.
    parser.add_argument("--allow-host", action="append", default=[])
    # @2jpplxm7: display names for issuer AIDs, shown on the stage page only.
    parser.add_argument("--issuer-name", action="append", default=[])
    args = parser.parse_args(argv)
    if args.operator is not None:
        try:
            canonical_aid(args.operator)
        except fiki.FikiError:
            parser.error("operator")
    for host in args.allow_host:
        # A port spelled as a browser sends it: no leading zero, and never 80, which a browser
        # leaves out of an http Host header (Codex on #7).
        found = re.fullmatch(r"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+localhost):([1-9][0-9]{0,4})", host)
        if found is None or not 1 <= int(found.group(2)) <= 65535 or found.group(2) == "80":
            parser.error("allowed host")
    verifiers, verifier_oobis = {}, {}
    for spec in args.trust_verifier:
        aid, _, rest = spec.partition("=")
        name, _, oobi = rest.partition("=")
        if (re.fullmatch(r"[BE][A-Za-z0-9_-]{43}", aid) is None or not 1 <= len(name) <= 80
                or any(ord(char) < 32 or ord(char) == 127 for char in name) or aid in verifiers):
            parser.error("trusted verifier")
        if oobi:
            try:
                address = urlsplit(oobi) if len(oobi) <= 2048 and not any(
                    ord(char) <= 32 or ord(char) == 127 for char in oobi) else None
            except ValueError:
                address = None
            if (address is None or address.scheme not in ("http", "https") or not address.netloc
                    or address.username or address.password or address.query
                    or address.fragment
                    or not (address.path + "/").startswith(f"/oobi/{aid}/")
                    or {".", ".."} & set(address.path.split("/")) or "%" in address.path):
                parser.error("trusted verifier OOBI")
            verifier_oobis[aid] = oobi
        verifiers[aid] = name
    issuer_names = {}
    for spec in args.issuer_name:
        aid, _, name = spec.partition("=")
        if (re.fullmatch(r"[BE][A-Za-z0-9_-]{43}", aid) is None or not 1 <= len(name) <= 80
                or any(ord(char) < 32 or ord(char) == 127 for char in name) or aid in issuer_names):
            parser.error("issuer name")
        issuer_names[aid] = name
    if not 1 <= args.port <= 65535:
        parser.error("port")
    if args.witnessless:
        if args.witness or args.toad is not None:
            parser.error("witness posture")
    elif not args.witness or args.toad is None or not 1 <= args.toad <= len(args.witness) <= 16:
        parser.error("witness posture")
    for oobi in args.witness:
        if len(oobi) > 2048:
            parser.error("witness OOBI")
        if any(ord(char) <= 32 or ord(char) == 127 for char in oobi):
            parser.error("witness OOBI")
        try:
            address = urlsplit(oobi)
        except ValueError:
            parser.error("witness OOBI")
        if (address.scheme not in ("http", "https") or not address.netloc
                or address.username or address.password or address.query or address.fragment
                or re.fullmatch(r"/oobi/[^/]+/controller", address.path) is None):
            parser.error("witness OOBI")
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
            trust = {"verifiers": verifiers, "verifier_oobis": verifier_oobis}
            holder = (Holder(box, **trust) if args.witnessless else
                      Holder(box, witness_oobis=tuple(args.witness), toad=args.toad, **trust))
            app = create_app(holder, port=args.port, pairing_code=code, branding=branding,
                             operator=args.operator, allowed_hosts=list(args.allow_host),
                             issuer_names=issuer_names)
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
