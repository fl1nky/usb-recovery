"""Schema-25 linked messages, real SQLite WAL history, controlled CLR wire data.

The fixture is independent of the parser but is not a real phone capture and
does not substitute for testing upstream Swift's writer on an iPhone.
"""
from pathlib import Path
import datetime as dt
import hashlib
import json
import shutil
import sqlite3
import struct
import sys
import tempfile
import tracemalloc
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'helpers/recovery_engine'),str(ROOT/'tests')]
import engine
import telegram_auto
import telegram_postbox
import archive_search
import archive_text
from build_telegram_postbox_fixtures import extract


def inventory(root):return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}


class PostboxTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='controlled-postbox25-');self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name);self.inputs=self.base/'inputs';self.manifest=extract(self.inputs);self.sequence=0

    def analyze(self,relative,fragments=False,kind=None):
        self.sequence+=1;out=self.base/('archive-'+str(self.sequence));before=inventory(self.inputs)
        root=str(self.inputs/relative)
        with patch.object(engine,'emit'):
            summary=telegram_auto.analyze(dict(protocol=1,operation='telegram_analyze',destination=str(out),
                options=dict(roots=[dict(path=root,kind=kind) if kind else root],scan_fragments=fragments)),engine.Importer,lambda *a,**k:None)
        self.assertEqual(before,inventory(self.inputs))
        rows=[json.loads(line) for line in (out/'messages.jsonl').read_text('utf-8').splitlines()]
        return out,summary,rows

    def test_frozen_independent_writer_and_observed_fields(self):
        self.assertIn('not_phone_capture',self.manifest['fixture_kind'])
        writer=ROOT/'tests/postbox_oracle/PostboxWriter.cs'
        self.assertEqual(hashlib.sha256(writer.read_bytes()).hexdigest(),self.manifest['producer_sha256'])
        self.assertNotIn('telegram_postbox',(ROOT/'tests/postbox_oracle/produce.py').read_text('utf-8'))
        output,summary,rows=self.analyze('positive')
        self.assertEqual(len(rows),4)
        self.assertEqual(summary['native_records'],4)
        self.assertEqual(summary['history_messages'],3)
        self.assertEqual(summary['unsent_records'],1)
        for expected in self.manifest['expected']:
            if not expected['text']:continue
            row=next(r for r in rows if r['message_id']==str(expected['namespace'])+':'+str(expected['mid']))
            self.assertEqual((row['chat_id'],row['text'],row['sender_id']),(expected['peer'],expected['text'],expected['sender']))
            self.assertEqual(dt.datetime.fromisoformat(row['timestamp']).timestamp(),expected['date'])
            self.assertTrue(row['application_confirmed']);self.assertIsNone(row['deleted']);self.assertEqual(row['attachments'],[])
            self.assertEqual(len(row['native_postbox_value_sha256']),64)
            self.assertIn('linked:t4',row['source_record']);self.assertIn('not_decoded',row['completeness'])
            self.assertEqual(row['record_kind'],'telegram_ios_postbox_unsent' if expected['unsent'] else 'telegram_ios_postbox_message')
        self.assertEqual(len({r['message_id'] for r in rows}),4,'Different namespaces never merge identical text and numeric IDs')
        for forbidden in ('ATTRIBUTE_NEVER_MESSAGE','OPAQUE_NEVER_MESSAGE','MEDIA_URL_NEVER_FETCH','FORWARD_SIGNATURE_NEVER_MESSAGE','PSA_NEVER_MESSAGE'):
            self.assertEqual(archive_search.search(dict(protocol=1,operation='search',archive=str(output),query=forbidden))['total'],0)

    def test_strict_schema_bounds_index_links_and_unknown_version(self):
        for folder in (self.inputs/'controls').iterdir():
            with self.subTest(control=folder.name):
                _,summary,rows=self.analyze('controls/'+folder.name)
                self.assertEqual((summary['native_records'],rows),(0,[]))
                self.assertEqual(summary['history_messages'],0)

    def test_committed_wal_delete_recovers_previous_record_without_deletion_claim(self):
        output,summary,rows=self.analyze('wal')
        self.assertEqual((summary['native_records'],len(rows)),(1,1))
        row=rows[0]
        self.assertEqual(row['text'],self.manifest['expected'][0]['text'])
        self.assertEqual(row['evidence_kind'],'previous');self.assertEqual(row['wal_proof'],'all_pages_from_validated_wal')
        self.assertIsNone(row['deleted']);self.assertEqual(summary['deleted_supported_records'],0)
        self.assertIn('t7(key=',row['source_record'])
        reports = [r for r in json.loads((output/'sources.json').read_text('utf-8'))['sources']
                   if r.get('code')=='TELEGRAM_POSTBOX_RECORDS_CHECKED']
        self.assertIn(('provided_current_view','empty_table',0),
                      [(r['snapshot_kind'],r['profile_status'],r['records']) for r in reports])
        self.assertIn(('previous_wal_commit','readable_text',row['snapshot_id']),
                      [(r['snapshot_kind'],r['profile_status'],r['snapshot_id']) for r in reports])
        self.assertNotIn('TELEGRAM_SQLITE_SCHEMA_UNSUPPORTED',summary['warnings'])

    def test_empty_vs_incomplete_vs_unsupported_snapshot(self):
        for folder,expected in [('empty','empty_table'),('unlinked','checked_no_supported_text'),('version',None)]:
            with self.subTest(folder=folder):
                output,summary,rows=self.analyze('controls/'+folder)
                self.assertEqual(rows,[])
                reports=[r for r in json.loads((output/'sources.json').read_text('utf-8'))['sources']
                         if r.get('code')=='TELEGRAM_POSTBOX_RECORDS_CHECKED']
                self.assertEqual(len(reports),1)
                self.assertEqual(reports[0].get('profile_status'),expected)
                self.assertEqual('TELEGRAM_SQLITE_SCHEMA_UNSUPPORTED' in summary['warnings'],expected is None)
                if folder=='unlinked':self.assertGreater(reports[0]['rejected'],0)

    def test_bad_wal_tail_does_not_label_last_known_commit_as_current_or_previous(self):
        source=self.inputs/'bad-tail';shutil.copytree(self.inputs/'wal',source)
        with (source/'db_sqlite-wal').open('ab') as wal:wal.write(b'torn-tail')
        output,summary,rows=self.analyze('bad-tail')
        reports=[r for r in json.loads((output/'sources.json').read_text('utf-8'))['sources']
                 if r.get('code')=='TELEGRAM_POSTBOX_RECORDS_CHECKED']
        self.assertIn(('latest_verified_wal_prefix','empty_table'),[(r['snapshot_kind'],r['profile_status']) for r in reports])
        self.assertNotIn('provided_current_view',[r['snapshot_kind'] for r in reports])
        self.assertEqual(len(rows),1)
        self.assertTrue(all(r['deleted'] is None for r in rows))
        self.assertEqual(summary['deleted_supported_records'],0)

    def test_index_provenance_matches_bytes_in_supplied_synthetic_db(self):
        _,_,rows=self.analyze('positive')
        with sqlite3.connect((self.inputs/'positive/db_sqlite').as_uri()+'?mode=ro&immutable=1',uri=True) as db:
            for row in rows:
                key=bytes.fromhex(row['source_record'].split('t7(key=',1)[1].split(',',1)[0])
                value=db.execute('SELECT value FROM t7 WHERE key=?',(key,)).fetchone()[0]
                k4=key[:12]+key[16:]
                v4=db.execute('SELECT value FROM t4 WHERE key=?',(k4,)).fetchone()[0]
                self.assertEqual(row['native_postbox_value_sha256'],hashlib.sha256(value).hexdigest())
                self.assertIn(f'linked:t4(key={k4.hex()},value={v4.hex()})',row['source_record'])
                self.assertIsNone(row['deleted'])
        db.close()

    def test_bad_key_is_bounded_before_python_and_remaining_good_rows_are_kept(self):
        source=self.base/'oversize.db';shutil.copyfile(self.inputs/'positive/db_sqlite',source)
        db=sqlite3.connect(source);self.addCleanup(db.close)
        db.execute('INSERT INTO t7 VALUES(zeroblob(8388608),zeroblob(4194304))')
        report={}
        tracemalloc.start()
        try:
            # The normal small test rows contain one 120 KB body. This bound
            # is for Python allocations, deliberately not full SQLite/RSS.
            rows=list(telegram_postbox.messages(db,30,report=report))
            peak=tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(report['TELEGRAM_POSTBOX_KEY_INVALID'],1)
        self.assertEqual(len(rows),5)
        self.assertLess(peak,2*1024*1024)

    def test_opaque_or_empty_filename_neither_proves_encryption_nor_chat(self):
        for name,raw in [('opaque',b'non-SQLite fixture bytes '*20),('empty-file',b'')]:
            (self.inputs/name).mkdir()
            source=self.inputs/name/'db_sqlite';source.write_bytes(raw)
            output,summary,rows=self.analyze(name)
            self.assertEqual((rows,summary['native_records'],summary['encrypted_sources']),([],0,0))
            self.assertEqual(summary['readable_sources'],0)
            report=next(r for r in json.loads((output/'sources.json').read_text('utf-8'))['sources']
                        if r.get('code')=='TELEGRAM_DB_NO_READABLE_SQLITE_HEADER')
            self.assertEqual((report['bytes'],report['application_confirmed'],report['source']),
                             (len(raw),False,str(source)))
            self.assertEqual(json.loads((output/'acquisition.json').read_text('utf-8'))['Files'],[])
            # The GUI selects a single file as a dump with fragment scanning.
            _,direct,records=self.analyze(name+'/db_sqlite',fragments=True,kind='dump')
            self.assertIn('TELEGRAM_DB_NO_READABLE_SQLITE_HEADER',direct['warnings'])
            self.assertEqual((direct['readable_sources'],direct['fragment_records'],records),(0,0,[]))

    def test_device_wide_backup_is_not_ingested_as_a_telegram_folder(self):
        mobile=self.inputs/'backup';bucket=mobile/'ab';bucket.mkdir(parents=True)
        # Valid synthetic Postbox bytes and a real SQLite manifest make the
        # test fail if the generic file-header scanner traverses this folder.
        with sqlite3.connect(mobile/'Manifest.db') as manifest:
            manifest.execute('CREATE TABLE Files(fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT)')
        manifest.close()
        (mobile/'Manifest.plist').write_bytes(b'<plist><dict/></plist>')
        shutil.copyfile(self.inputs/'positive/db_sqlite',bucket/('ab'*20))
        for selected in ('backup','backup/Manifest.db','backup/Manifest.plist','backup/ab','backup/ab/'+('ab'*20)):
            with self.subTest(selected=selected):
                output,summary,rows=self.analyze(selected)
                self.assertIn('TELEGRAM_IOS_BACKUP_SELECT_APP_FILES',summary['warnings'])
                self.assertEqual((rows,summary['readable_sources']),([],0))
                self.assertEqual(json.loads((output/'acquisition.json').read_text('utf-8'))['Files'],[])

    def test_search_paging_reimport_and_safe_html(self):
        output,summary,rows=self.analyze('positive')
        found=archive_search.search(dict(protocol=1,operation='search',archive=str(output),query='рецепт|Unsent',query_mode='regex',app='Telegram'))
        self.assertEqual(found['total'],3)
        longrow=next(r for r in rows if r['message_id']=='0:8')
        found=archive_search.search(dict(protocol=1,operation='search',archive=str(output),query='Long Postbox',app='Telegram'))['records'][0]
        page=archive_text.read_page(dict(protocol=1,operation='message_page',archive=str(output),record_key=found['archive_record_key'],text_offset=30000,limit=65536))
        self.assertTrue(page['text']);self.assertIn('Я',page['text']);self.assertEqual(longrow['text'].count('Я'),60000)
        self.assertEqual(found['native_postbox_value_sha256'],longrow['native_postbox_value_sha256'])
        html=(output/'Переписки.html').read_text('utf-8')
        self.assertNotIn('<img src=x onerror=alert(1)>',html)
        self.inputs.joinpath('reimport').mkdir()
        for path in output.iterdir():
            if path.is_file():shutil.copyfile(path,self.inputs/'reimport'/path.name)
        _,again,imported=self.analyze('reimport')
        self.assertEqual({r['message_id'] for r in imported},{r['message_id'] for r in rows})
        self.assertTrue(all(r['provenance_verification']=='provided_archive_metadata' for r in imported))

    def test_same_text_changed_record_in_real_wal_preserves_versions(self):
        working=self.base/'working.db';shutil.copyfile(self.inputs/'positive/db_sqlite',working)
        db=sqlite3.connect(working)
        try:
            db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA wal_autocheckpoint=0')
            db.execute('VACUUM');db.commit()
            key,value=db.execute('SELECT key,value FROM t7 WHERE length(value)<1000 ORDER BY key LIMIT 1').fetchone()
            changed=bytearray(value);struct.pack_into('<I',changed,5,3)
            db.execute('UPDATE t7 SET value=? WHERE key=?',(bytes(changed),key));db.commit()
            target=self.inputs/'wal-edit/db_sqlite';target.parent.mkdir()
            for suffix in ('','-wal','-shm'):shutil.copyfile(str(working)+suffix,str(target)+suffix)
        finally:db.close()
        _,summary,rows=self.analyze('wal-edit')
        variants=[r for r in rows if 'key='+key.hex() in r['source_record']]
        self.assertEqual(len(variants),2)
        self.assertEqual(len({r['text'] for r in variants}),1)
        self.assertEqual(len({r['native_postbox_value_sha256'] for r in variants}),2)
        self.assertTrue(any(r['evidence_kind']=='previous' for r in variants))
        self.assertTrue(all(r.get('deleted') is None for r in variants))

    def test_decoder_rejects_all_truncations_and_large_counts(self):
        db=sqlite3.connect(self.inputs/'positive/db_sqlite')
        key,value=db.execute('SELECT key,value FROM t7 ORDER BY length(value) LIMIT 1').fetchone()
        index=db.execute('SELECT value FROM t4 WHERE key=?',(key[:12]+key[16:],)).fetchone()[0]
        db.close()
        for size in range(len(value)):
            with self.assertRaises(telegram_postbox.PostboxError):telegram_postbox.decode(key,value[:size],index)
        with self.assertRaises(telegram_postbox.PostboxError):telegram_postbox.decode(key,value+b'\x00',index)
        self.assertEqual(value[9],0)
        malformed=bytearray(value);struct.pack_into('<i',malformed,20,0x7fffffff)
        with self.assertRaises(telegram_postbox.PostboxError):telegram_postbox.decode(key,bytes(malformed),index)


if __name__=='__main__':unittest.main()
