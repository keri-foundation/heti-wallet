"""One real keripy witness for wallet integration tests.

The witness serves HTTP and receipts controller events under an hio scheduler.
Only the port discovery is test scaffolding; heti sees an ordinary witness OOBI.
"""

import asyncio
import socket

from hio.base import doing
from keri.app import configing, habbing, indirecting, storing
from keri.core import signing
from keri.help import helping


def _free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Witness:
    """Own the witness scheduler and all of its temporary keripy stores."""

    async def __aenter__(self):
        name = "wallet-witness"
        for attempt in range(8):
            http_port, tcp_port = _free_port(), _free_port()
            if http_port == tcp_port:
                continue
            config = configing.Configer(name=name, base="", temp=True,
                                        reopen=True, clear=False)
            self.url = f"http://127.0.0.1:{http_port}/"
            config.put({name: {"dt": helping.nowIso8601(), "curls": [self.url]}})
            self.environment = habbing.Habery(
                name=name, base="", temp=True, cf=config,
                salt=signing.Salter(raw=b"wallet-witness--").qb64,
            )
            self.mailbox = storing.Mailboxer(name=name, base=self.environment.base,
                                             temp=True)
            try:
                doers = indirecting.setupWitness(
                    alias=name, hby=self.environment, mbx=self.mailbox,
                    tcpPort=tcp_port, httpPort=http_port,
                )
            except RuntimeError:
                self.environment.close(clear=True)
                self.mailbox.close(clear=True)
                if attempt == 7:
                    raise
                continue
            self.aid = self.environment.habByName(name).pre
            self.oobi = f"{self.url}oobi/{self.aid}/controller"
            self.scheduler = doing.Doist(tock=0.03125, doers=doers)
            self.scheduler.enter()
            self.pump = asyncio.create_task(self._serve())
            await asyncio.sleep(0.2)
            return self
        raise RuntimeError("Could not allocate witness ports.")

    async def _serve(self):
        while True:
            self.scheduler.recur()
            await asyncio.sleep(self.scheduler.tock)

    async def __aexit__(self, *_):
        self.pump.cancel()
        try:
            await self.pump
        except asyncio.CancelledError:
            pass
        self.scheduler.exit()
        self.environment.close(clear=True)
        self.mailbox.close(clear=True)

