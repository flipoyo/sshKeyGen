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
* ``index`` (``UkeyIndex``, ``HostRecord``), ``sshconfig`` (``read_part``, ``write_part``, ``outside_part``, the marks) and
  ``deploy`` (``DeployLine``, ``adopt``, ``record``, ``block_text``, ``short_host``; the function ``deploy.deploy`` stays in its
  module, as the package's ``deploy`` is that module): the sealed index of Host records, genkey's marked part of
  ``~/.ssh/config`` and ``genkey deploy`` and ``genkey adopt``.
* ``GpgRecord``, ``GPG_INFO``, ``GPG_SUFFIX`` of ``keygen`` and ``gpg`` (``GpgError``, ``RotationReport``, ``throwaway_home``):
  the GPG key of a repository, sealed in ``<uid>.gpg.ukey``, and git-crypt's GPG mode (``genkey gpg-create``, ``crypt-add-user``,
  ``crypt-remove-user``, ``crypt-migrate``, ``crypt-users``). The functions stay in the module ``sshKeyGen.gpg``.
* ``temp`` (``LIFETIME_DEFAULT``, ``LIFETIME_MAX``, ``LIFETIME_MIN``, ``TempError``, ``TempKey``, ``parse_lifetime``) and
  ``tempagent`` (``ServeLine``, ``ServeReport``): the ssh keys that end of ``genkey temp``. The functions stay in the modules
  ``sshKeyGen.temp`` and ``sshKeyGen.tempagent``.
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
from sshKeyGen.deploy import DeployLine, adopt, block_text, record, short_host
from sshKeyGen.gitcrypt import DEFAULT_REMAIN, MAX_REMAIN, GitCrypt, GitCryptError, LockReport, UnlockReport
from sshKeyGen.gpg import GpgError, RotationReport, throwaway_home
from sshKeyGen.hosts import HostEntry, read_host
from sshKeyGen.index import HostRecord, UkeyIndex
from sshKeyGen.keygen import (
    BACKUP_INFO,
    BLOB_MAGIC,
    BLOB_MAX,
    CRYPT_INFO,
    GPG_INFO,
    GPG_SUFFIX,
    INDEX_INFO,
    INDEX_SUFFIX,
    GpgRecord,
    KeyGen,
    KeyGenError,
    PolicyError,
    SshKey,
    StoreFile,
    UniversalKeyError,
    UseReport,
    __version__,
    check_key_passphrase,
    check_label,
    check_not_master_password,
    check_password,
    derive,
    key_name,
    level_host,
)
from sshKeyGen.sshconfig import MARK_BEGIN, MARK_END, outside_part, read_part, write_part
from sshKeyGen.temp import (
    LIFETIME_DEFAULT,
    LIFETIME_MAX,
    LIFETIME_MIN,
    TempError,
    TempKey,
    parse_lifetime,
)
from sshKeyGen.tempagent import ServeLine, ServeReport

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
    "GPG_INFO",
    "GPG_SUFFIX",
    "INDEX_INFO",
    "INDEX_SUFFIX",
    "LIFETIME_DEFAULT",
    "LIFETIME_MAX",
    "LIFETIME_MIN",
    "MARK_BEGIN",
    "MARK_END",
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
    "DeployLine",
    "FdSource",
    "GitCrypt",
    "GitCryptError",
    "GpgError",
    "GpgRecord",
    "HostEntry",
    "HostRecord",
    "IdentityList",
    "IdentityView",
    "KeyGen",
    "KeyGenError",
    "KeyView",
    "LocalEnv",
    "LockReport",
    "PolicyError",
    "PromptSource",
    "RotationReport",
    "SecretSource",
    "ServeLine",
    "ServeReport",
    "SshKey",
    "StoreFile",
    "TempError",
    "TempKey",
    "UkeyIndex",
    "UniversalKeyError",
    "UnlockReport",
    "UseReport",
    "WalletAdapter",
    "WalletError",
    "__version__",
    "adopt",
    "adopt_from_wallet",
    "archive_info",
    "archive_name",
    "block_text",
    "check_key_passphrase",
    "check_label",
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
    "level_host",
    "list_identities",
    "outside_part",
    "pack_store",
    "parse_lifetime",
    "read_host",
    "read_part",
    "read_secret",
    "record",
    "short_host",
    "throwaway_home",
    "unpack_store",
    "wipe",
    "write_part",
]
