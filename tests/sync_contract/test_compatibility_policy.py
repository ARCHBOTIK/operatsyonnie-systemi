"""Executable model of compatibility decisions, with no production I/O."""
from dataclasses import dataclass, replace
from enum import Enum
import unittest


class Decision(Enum):
    LOCAL_ONLY = "local_only"
    STOP_AND_PRESERVE = "stop_and_preserve"
    NEED_COMPATIBLE_CLIENT = "need_compatible_client"
    NEED_TRUSTED_SOURCE = "need_trusted_source"
    NEED_VERIFIED_BACKUP = "need_verified_backup"
    NEED_EXCLUSIVE_WRITER = "need_exclusive_writer"
    PREPARE_ONLY = "prepare_only"
    READY_FOR_EXPLICIT_COMMIT = "ready_for_explicit_commit"
    RECONCILE = "reconcile"


@dataclass(frozen=True)
class Evidence:
    flag: bool = True
    trusted_source: bool = True
    supported_protocol: bool = True
    source_exists: bool = True
    verified_backup: bool = True
    exclusive_writer: bool = True
    staging_verified: bool = True
    explicitly_confirmed: bool = True
    failed_transaction: bool = False
    remote_may_have_committed: bool = False


def decide(e):
    if e.remote_may_have_committed and (e.failed_transaction or not e.flag):
        return Decision.RECONCILE
    if e.failed_transaction:
        return Decision.STOP_AND_PRESERVE
    if not e.flag:
        return Decision.LOCAL_ONLY
    if not (e.source_exists and e.trusted_source):
        return Decision.NEED_TRUSTED_SOURCE
    if not e.supported_protocol:
        return Decision.NEED_COMPATIBLE_CLIENT
    if not e.verified_backup:
        return Decision.NEED_VERIFIED_BACKUP
    if not e.exclusive_writer:
        return Decision.NEED_EXCLUSIVE_WRITER
    if not (e.staging_verified and e.explicitly_confirmed):
        return Decision.PREPARE_ONLY
    return Decision.READY_FOR_EXPLICIT_COMMIT


class CompatibilityTests(unittest.TestCase):
    def test_flag_disabled_does_not_migrate(self):
        self.assertIs(decide(replace(Evidence(), flag=False)), Decision.LOCAL_ONLY)

    def test_unverified_backup_or_parallel_writer(self):
        self.assertIs(decide(replace(Evidence(), verified_backup=False)), Decision.NEED_VERIFIED_BACKUP)
        self.assertIs(decide(replace(Evidence(), exclusive_writer=False)), Decision.NEED_EXCLUSIVE_WRITER)

    def test_missing_source_and_unsupported_schema(self):
        self.assertIs(decide(replace(Evidence(), source_exists=False)), Decision.NEED_TRUSTED_SOURCE)
        self.assertIs(decide(replace(Evidence(), supported_protocol=False)), Decision.NEED_COMPATIBLE_CLIENT)

    def test_no_commit_without_verified_staging_and_confirmation(self):
        for field in ("staging_verified", "explicitly_confirmed"):
            with self.subTest(field=field):
                self.assertIs(decide(replace(Evidence(), **{field: False})), Decision.PREPARE_ONLY)
        self.assertIs(decide(Evidence()), Decision.READY_FOR_EXPLICIT_COMMIT)

    def test_failed_migration_preserves_data_and_uncertainty(self):
        self.assertIs(decide(replace(Evidence(), failed_transaction=True)), Decision.STOP_AND_PRESERVE)
        self.assertIs(decide(replace(Evidence(), flag=False, remote_may_have_committed=True)), Decision.RECONCILE)
        self.assertIs(decide(replace(Evidence(), failed_transaction=True, remote_may_have_committed=True)), Decision.RECONCILE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
