# Copyright (c) Meta Platforms, Inc. and affiliates.

"""
Store interfaces only the CLI needs, extending threatexchange.storage.interfaces.

These add methods without changing the shared interfaces, which HMA also
implements.
"""

import abc

from threatexchange.storage import interfaces as iface


class ICliSignalExchangeStore(iface.ISignalExchangeStore):
    """ISignalExchangeStore, plus what the CLI's fetch command needs"""

    @abc.abstractmethod
    def exchange_request_full_refetch(self, name: str) -> None:
        """
        Make the next fetch for the exchange start over, without a checkpoint.

        Unlike deleting the exchange, its stored records are kept until that
        fetch is up to date: then any it didn't see are deleted.
        """
