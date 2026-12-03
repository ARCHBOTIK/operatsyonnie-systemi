from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest

from snapshot import capture, restore_verified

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
        with sqlite3.connect(self.origin) as before,sqlite3.connect(self.restored) as after:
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

    def test_disallows_mixed_credential_database(self):
        with sqlite3.connect(self.origin) as conn:
            conn.execute('CREATE TABLE device_credentials(digest BLOB)')
        with self.assertRaisesRegex(ValueError,'standalone'):
            capture(self.origin,self.archive)
        self.assertFalse(self.archive.exists())

    def test_refuses_unreviewed_column_in_existing_table(self):
        with sqlite3.connect(self.origin) as conn:
            conn.execute('ALTER TABLE receipts ADD COLUMN secret BLOB')
        with self.assertRaisesRegex(ValueError,'extension'):
            capture(self.origin,self.archive)
        self.assertFalse(self.archive.exists())
