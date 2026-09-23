"""Named refusals at the local HTTP boundary."""


class WalletError(Exception):
    """A safe public description; never include private or supplied values."""

    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
