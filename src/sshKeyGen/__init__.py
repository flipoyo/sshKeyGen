"""sshKeyGen: ssh keys from one login and one password, compatible with atCGS.

Besides ``KeyGen`` and ``SshKey``, two read-only records describe what genkey found or did:

* ``StoreFile``: one sealed file of the store folder (``path``, ``kind`` ``"ukey"``/``"crypt"``/``"bak"``,
  ``size``, ``mode``, ``mtime``), listed by ``KeyGen.store_files()`` with no secret (``genkey where``).
* ``UseReport``: what ``KeyGen.use_key(name)`` did to one ``Host`` block of the ssh config
  (``host``, ``config_path``, ``before``, ``after``, ``changed``, ``backup``, ``test``, ``account``),
  the logic of ``genkey use``; ``KeyGen.set_identity_file`` is its one edit.
* ``CleanItem``, ``CleanReport``, ``CleanOptions``, ``CleanCancelled``, ``LocalEnv``, ``explore`` and ``clean_up``:
  the local memory clean-up of ``genkey local-memory-clean-up`` (package ``sshKeyGen.cleanup``).
* ``secret`` (``read_secret``, ``wipe``, ``is_tmpfs``, ``adopt_from_wallet``, the three sources), ``UnlockReport``
  with ``DEFAULT_REMAIN`` and ``MAX_REMAIN`` of ``gitcrypt``, and ``identity`` (``list_identities``, ``IdentityList``,
  ``IdentityView``, ``KeyView``): the git-crypt key from the wallet, the timed relock and ``genkey identity list``.
"""

from sshKeyGen.archive import (
    ARCHIVE_SUFFIX,
    ArchiveError,
    ArchiveInfo,
    archive_info,
    archive_name,
    check_pseudo,
    default_pseudo,
    item_title,
    pack_store,
    unpack_store,
)
from sshKeyGen.cleanup import CleanCancelled, CleanItem, CleanOptions, CleanReport, LocalEnv, clean_up, explore
from sshKeyGen.gitcrypt import DEFAULT_REMAIN, MAX_REMAIN, GitCrypt, GitCryptError, LockReport, UnlockReport
from sshKeyGen.hosts import HostEntry, read_host
from sshKeyGen.keygen import (
    BACKUP_INFO,
    BLOB_MAGIC,
    BLOB_MAX,
    CRYPT_INFO,
    KeyGen,
    KeyGenError,
    PolicyError,
    SshKey,
    StoreFile,
    UniversalKeyError,
    UseReport,
    __version__,
    check_key_passphrase,
    check_not_master_password,
    check_password,
    derive,
    key_name,
)

try:  # the wallet adapters import keygen, never the reverse; absent only in a trimmed copy
    from sshKeyGen.wallet import (
        WALLETS,
        BitwardenAdapter,
        WalletAdapter,
        WalletError,
        get_adapter,
    )
except ImportError:  # pragma: no cover
    pass

from sshKeyGen.identity import IdentityList, IdentityView, KeyView, list_identities
from sshKeyGen.secret import (
    AttachmentSource,
    FdSource,
    PromptSource,
    SecretSource,
    adopt_from_wallet,
    is_tmpfs,
    read_secret,
    wipe,
)

__all__ = [
    "ARCHIVE_SUFFIX",
    "BACKUP_INFO",
    "BLOB_MAGIC",
    "BLOB_MAX",
    "CRYPT_INFO",
    "DEFAULT_REMAIN",
    "MAX_REMAIN",
    "WALLETS",
    "ArchiveError",
    "ArchiveInfo",
    "AttachmentSource",
    "BitwardenAdapter",
    "CleanCancelled",
    "CleanItem",
    "CleanOptions",
    "CleanReport",
    "FdSource",
    "GitCrypt",
    "GitCryptError",
    "HostEntry",
    "IdentityList",
    "IdentityView",
    "KeyGen",
    "KeyGenError",
    "KeyView",
    "LocalEnv",
    "LockReport",
    "PolicyError",
    "PromptSource",
    "SecretSource",
    "SshKey",
    "StoreFile",
    "UniversalKeyError",
    "UnlockReport",
    "UseReport",
    "WalletAdapter",
    "WalletError",
    "__version__",
    "adopt_from_wallet",
    "archive_info",
    "archive_name",
    "check_key_passphrase",
    "check_not_master_password",
    "check_password",
    "check_pseudo",
    "clean_up",
    "default_pseudo",
    "derive",
    "explore",
    "get_adapter",
    "is_tmpfs",
    "item_title",
    "key_name",
    "list_identities",
    "pack_store",
    "read_host",
    "read_secret",
    "unpack_store",
    "wipe",
]
