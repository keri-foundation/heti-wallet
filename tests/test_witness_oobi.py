"""The wallet's holder OOBI resolves through a real local witness."""

import pytest
from urllib.parse import urlsplit

from heti.anchored import produce
from heti.errors import BakoboError

from heti_wallet.holder import Holder
from tests.witnesses import Witness


PASSCODE = "0123456789abcdefghijk"


async def test_witnessed_identity_oobi_resolves_in_separate_lockbox(tmp_path):
    async with Witness() as witness:
        with produce.Lockbox.create(path=str(tmp_path / "holder"), passcode=PASSCODE,
                                    timeout=8.0) as box:
            with produce.Lockbox.create(path=str(tmp_path / "verifier"),
                                        passcode=PASSCODE, timeout=8.0) as verifier_box:
                identity = await Holder(box, witness_oobis=(witness.oobi,), toad=1).identity()
                restored = await Holder(box, witness_oobis=(witness.oobi,), toad=1).identity()
                assert restored == identity
                assert len(identity["oobis"]) == 1
                address = urlsplit(identity["oobis"][0])
                assert address.scheme == "http"
                assert address.netloc == urlsplit(witness.url).netloc
                assert address.path == f"/oobi/{identity['aid']}/witness/{witness.aid}"
                assert address.query == address.fragment == ""

                resolved = await verifier_box.add_other(oobi=identity["oobis"][0])
                assert resolved.aid == identity["aid"]


async def test_unreachable_witness_refuses_identity_without_minting(tmp_path):
    async with Witness() as witness:
        unreachable = f"http://127.0.0.1:0/oobi/{witness.aid}/controller"
        with produce.Lockbox.create(path=str(tmp_path / "holder"), passcode=PASSCODE,
                                    timeout=1.0) as box:
            holder = Holder(box, witness_oobis=(unreachable,), toad=1)
            with pytest.raises(BakoboError) as failure:
                await holder.identity()
            assert failure.value.code.endswith(".r")
            assert not any(facet.alias == "wallet-holder" for facet in box.facets())
