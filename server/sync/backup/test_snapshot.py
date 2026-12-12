from contextlib import closing
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
import sys
import stat
from unittest.mock import patch

from snapshot import capture, restore_verified

@unittest.skipUnless(os.name == "posix", "server snapshots require POSIX directory fsync and owner-only permissions")
class BackupChecks(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.origin = self.root / 'original.db'
        self.archive = self.root / 'copy-v1.db'
        self.restored = self.root / 'separate.db'
        subprocess.run(["node","--input-type=module","-e","""
          import {openSyncStore} from '../store.mjs';
          const store=openSyncStore({database:process.argv[1],now:()=>0});
          const ctx={vault:'v',device:'device',keyEpoch:1};
          const id=i=>'00000000-0000-4000-8000-'+String(i).padStart(12,'0');
          const changes=[{operationId:id(1),recordId:id(2),revisionId:id(3),parentRevisions:[],
            keyEpoch:1,envelope:Buffer.from('opaque_fixture').toString('base64url')}];
          const data={schemaVersion:1,changes};
          store.push(ctx,id(4),Buffer.from(JSON.stringify(data)),data);
          const {cursor}=store.pull(ctx,null,10);
          store.ack(ctx,id(5),Buffer.from(JSON.stringify({cursor})),cursor);
          store.close();
        """,str(self.origin)],check=True,cwd=Path(__file__).parent,capture_output=True)

    def test_roundtrip_contains_events_receipts_cursors(self):
        value=capture(self.origin,self.archive)
        restore_verified(self.archive,value,self.restored)
        with closing(sqlite3.connect(self.origin)) as before,closing(sqlite3.connect(self.restored)) as after:
            for table,count in [('events',1),('receipts',2),('applied',1)]:
                rows=list(after.execute(f'SELECT * FROM {table}'))
                self.assertEqual(len(rows),count)
                self.assertEqual(rows,list(before.execute(f'SELECT * FROM {table}')))
        self.assertEqual(self.restored.stat().st_mode & 0o777,0o600)

    def test_corrupt_backup_and_no_replace_leave_original(self):
        value=capture(self.origin,self.archive)
        old=self.origin.read_bytes()
        with self.assertRaises(FileExistsError):
            restore_verified(self.archive,value,self.origin)
        with self.archive.open('ab') as stream:
            stream.write(b'synthetic corruption')
        with self.assertRaisesRegex(ValueError,'digest'):
            restore_verified(self.archive,value,self.restored)
        self.assertFalse(self.restored.exists())
        self.assertEqual(self.origin.read_bytes(),old)

    def test_file_and_directory_fsync_are_ordered_and_failure_is_reported(self):
        real_sync=os.fsync
        observed=[]
        def verify(fd):
            mode=os.fstat(fd).st_mode
            observed.append('directory' if stat.S_ISDIR(mode) else 'file')
            if stat.S_ISDIR(mode):
                raise OSError('synthetic directory sync failure')
            real_sync(fd)
        with patch('snapshot.os.fsync',side_effect=verify):
            with self.assertRaisesRegex(OSError,'directory sync failure'):
                capture(self.origin,self.archive)
        self.assertEqual(observed,['file','directory'])
        self.assertEqual(stat.S_IMODE(self.archive.stat().st_mode),0o600)
        self.assertEqual(self.archive.stat().st_uid,os.getuid())
        with self.assertRaises(FileExistsError):
            capture(self.origin,self.archive)

    def test_process_exit_before_publication_preserves_live_database(self):
        original=self.origin.read_bytes()
        child=subprocess.run([sys.executable,'-B','-c',"""
from pathlib import Path
import os,sys
import snapshot
def exit_before_publish(*args):
    os._exit(73)
snapshot.os.link=exit_before_publish
snapshot.capture(Path(sys.argv[1]), Path(sys.argv[2]))
""",str(self.origin),str(self.archive)],cwd=Path(__file__).parent,timeout=20)
        self.assertEqual(child.returncode,73)
        self.assertFalse(self.archive.exists())
        self.assertEqual(self.origin.read_bytes(),original)
        for draft in self.root.glob('.sync-*'):
            self.assertEqual(stat.S_IMODE(draft.stat().st_mode),0o600)
        restore_verified(self.archive,capture(self.origin,self.archive),self.restored)
        with closing(sqlite3.connect(self.restored)) as db:
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone(),('ok',))
            self.assertEqual(db.execute('SELECT COUNT(*) FROM events').fetchone(),(1,))

    def test_disallows_mixed_credential_database(self):
        with closing(sqlite3.connect(self.origin)) as conn:
            conn.execute('CREATE TABLE device_credentials(digest BLOB)')
        with self.assertRaisesRegex(ValueError,'standalone'):
            capture(self.origin,self.archive)
        self.assertFalse(self.archive.exists())

    def test_refuses_unreviewed_column_in_existing_table(self):
        with closing(sqlite3.connect(self.origin)) as conn:
            conn.execute('ALTER TABLE receipts ADD COLUMN secret BLOB')
        with self.assertRaisesRegex(ValueError,'extension'):
            capture(self.origin,self.archive)
        self.assertFalse(self.archive.exists())


@unittest.skipIf(os.name == "posix", "POSIX snapshots are covered by BackupChecks")
class UnsupportedPlatformChecks(unittest.TestCase):
    def test_refusal_precedes_any_writer_or_publication(self):
        from snapshot import publish
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / "snapshot.db"
            def unexpected_writer(_):
                self.fail("unsupported platforms must not begin a snapshot")
            with self.assertRaisesRegex(OSError, "POSIX"):
                publish(target, unexpected_writer)
            self.assertEqual(list(Path(work).iterdir()), [])
