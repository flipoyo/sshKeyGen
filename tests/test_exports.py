"""The package exports: every name of ``__all__`` resolves, the wallet names are the module's own objects."""

from __future__ import annotations

import sshKeyGen
from sshKeyGen import wallet

WALLET_NAMES = ("WALLETS", "BitwardenAdapter", "WalletAdapter", "WalletError", "get_adapter")


def test_every_name_of_all_resolves():
    assert [name for name in sshKeyGen.__all__ if not hasattr(sshKeyGen, name)] == []


def test_the_wallet_names_are_the_very_objects_of_the_wallet_module():
    for name in WALLET_NAMES:
        assert name in sshKeyGen.__all__
        assert getattr(sshKeyGen, name) is getattr(wallet, name)


def test_star_import_works():
    namespace: dict = {}
    exec("from sshKeyGen import *", namespace)  # noqa: S102
    assert all(name in namespace for name in sshKeyGen.__all__)


def test_the_wallet_names_are_imported_directly():
    import inspect

    source = inspect.getsource(sshKeyGen)
    assert "except ImportError" not in source
