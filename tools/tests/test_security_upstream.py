"""Exact Windows 156 checkpoint admission; no network or large cache download."""
import copy
from datetime import datetime, timezone
import unittest
from tools import fetch_upstream_cache as cache
from tools.tests.test_fetch_upstream_cache import metadata
from pathlib import Path

LEGACY_ROOT = Path(__file__).resolve().parent / 'fixtures/windows156-upstream'
LEGACY157_ROOT = Path(__file__).resolve().parent / 'fixtures/windows157-upstream'


class Windows159CacheBoundaryTests(unittest.TestCase):
    def test_current159_pins_the_reviewed_windows_artifact(self):
        pin, _ = cache.load_manifest('windows', 'x64', 50365783134)
        self.assertEqual(pin['chromium_version'], '159.0.8154.112')
        self.assertEqual(pin['ungoogled_commit'], 'f14b2da7fafc8546ae2b303fcbb5df360ecb04a3')
        self.assertEqual(pin['head_sha'], '605b889833622c8886334b148c7719ddaef1b856')
        self.assertEqual(pin['artifact']['id'], 17333946776)
        self.assertEqual(pin['artifact']['size_in_bytes'], 16440001144)
        self.assertEqual(pin['artifact']['digest'], 'sha256:83d59f51039a3e3a3dda4f5726bc0adda8c5c30edc8c0ffd68c9ca7db6f20bd3')

    def test_current159_cannot_adopt_previous_upstream_snapshots(self):
        for run in (43476895250, 45982157458, 48379224870):
            with self.subTest(run=run), self.assertRaisesRegex(cache.CacheMiss, 'run_id_mismatch'):
                cache.load_manifest('windows', 'x64', run)


class Windows156UpstreamTests(unittest.TestCase):
    def setUp(self):
        self.pin, self.identity = cache.load_manifest('windows', 'x64', 41098495420, root=LEGACY_ROOT)
        self.run, self.artifact = metadata(self.pin)
        self.run.update(status='in_progress', conclusion=None, run_attempt=1,
                        run_started_at='2026-10-30T17:24:06Z')
        self.artifact['created_at'] = '2026-10-31T02:24:28Z'
        self.producer = {'id':self.pin['producer_job_id'], 'name':self.pin['producer_job_name'],
            'run_id':self.pin['run_id'], 'run_attempt':1, 'head_sha':self.pin['head_sha'],
            'head_branch':self.pin['head_branch'], 'workflow_name':'build-x64',
            'status':'completed','conclusion':'success','started_at':'2026-10-30T21:00:00Z',
            'completed_at':'2026-10-31T02:25:30Z','steps':[{'name':'Run Stage',
                'status':'completed','conclusion':'success','started_at':'2026-10-30T21:05:00Z',
                'completed_at':'2026-10-31T02:25:00Z'}]}
        self.now=datetime(2026,10,31,3,tzinfo=timezone.utc)

    def validate(self, run=None, artifact=None, producer=None, pin=None):
        cache.validate_metadata(pin or self.pin,run or self.run,artifact or self.artifact,
            self.now,producer=self.producer if producer is None else producer)

    def test_historical_manifest_matches_exact_156_identity(self):
        self.assertEqual(self.pin['chromium_version'],'156.0.8078.79')
        self.assertEqual(self.pin['ungoogled_commit'],'28a211ab4ab6b83d919966a4f58a6df23cf4fb29')
        self.assertEqual(self.pin['head_sha'],'8492884eb30fdd9417ea7816aa92def805c97c74')
        self.assertEqual(self.pin['artifact']['id'],13026019178)
        self.assertEqual(self.pin['artifact']['digest'],'sha256:91907139b2379a922274807ec66b66fb427be525b22f66248cc2086e58041982')
        self.assertEqual(self.identity['producer_job_id'],124333249961)
        self.validate()

    def test_old_versions_and_wrong_runs_cannot_be_selected(self):
        for run in [40692824400,40811853097,41015794414,40699893733]:
            with self.subTest(run=run),self.assertRaisesRegex(cache.CacheMiss,'run_id_mismatch'):
                cache.load_manifest('windows','x64',run,root=LEGACY_ROOT)
        for version in ['155.0.8059.39','156.0.8078.73']:
            pin=copy.deepcopy(self.pin);pin['chromium_version']=version
            with self.subTest(version=version),self.assertRaisesRegex(cache.CacheMiss,'untrusted_checkpoint'):
                self.validate(pin=pin)

    def test_exact_successful_producer_is_mandatory(self):
        for key,value in [('id',124333249962),('head_sha','0'*40),('run_attempt',2),
                          ('workflow_name','build-arm'),('name','build / build-1'),
                          ('status','in_progress'),('conclusion','failure')]:
            producer=copy.deepcopy(self.producer);producer[key]=value
            with self.subTest(key=key),self.assertRaisesRegex(cache.CacheMiss,'untrusted_producer'):
                self.validate(producer=producer)
        with self.assertRaisesRegex(cache.CacheMiss,'untrusted_producer'):
            self.validate(producer={})

    def test_artifact_digest_size_provenance_and_expiration_are_mandatory(self):
        for key,value in [('id',13026019179),('digest','sha256:'+'0'*64),('size_in_bytes',1),
                          ('expired',True),('expires_at','2026-10-30T00:00:00Z')]:
            artifact=copy.deepcopy(self.artifact);artifact[key]=value
            with self.subTest(key=key),self.assertRaises(cache.CacheMiss):self.validate(artifact=artifact)
        artifact=copy.deepcopy(self.artifact);artifact['workflow_run']['head_sha']='0'*40
        with self.assertRaisesRegex(cache.CacheMiss,'artifact_provenance'):self.validate(artifact=artifact)

    def test_artifact_must_be_created_in_the_successful_stage(self):
        artifact=copy.deepcopy(self.artifact);artifact['created_at']='2026-10-31T02:26:00Z'
        with self.assertRaisesRegex(cache.CacheMiss,'artifact_creation_window'):self.validate(artifact=artifact)
        producer=copy.deepcopy(self.producer);producer['steps'][0]['conclusion']='failure'
        with self.assertRaisesRegex(cache.CacheMiss,'untrusted_producer_steps'):self.validate(producer=producer)

    def test_failed_run_and_wrong_attempt_rejected_even_with_successful_old_job(self):
        for change in [{'status':'completed','conclusion':'failure'},{'run_attempt':2}]:
            with self.subTest(change=change),self.assertRaises(cache.CacheMiss):self.validate(run={**self.run,**change})


class Windows157UpstreamTests(unittest.TestCase):
    def setUp(self):
        self.pin, self.identity = cache.load_manifest('windows', 'x64', 43476895250, root=LEGACY157_ROOT)
        self.run, self.artifact = metadata(self.pin)
        self.now = datetime(2026, 11, 16, 20, tzinfo=timezone.utc)

    def test_current_manifest_binds_the_completed157_build_and_exact_artifact(self):
        self.assertEqual(self.pin['chromium_version'], '157.0.8103.78')
        self.assertEqual(self.pin['ungoogled_commit'], '8c886dffc6ade39d8f7df5d64ace5a8824b455e1')
        self.assertEqual(self.pin['head_sha'], '20e9a348fc616bd73a366fbd5d8881613d6c5cb0')
        self.assertEqual(self.pin['artifact']['id'], 14150905341)
        self.assertEqual(self.pin['artifact']['size_in_bytes'], 16130498192)
        self.assertEqual(self.pin['artifact']['digest'], 'sha256:077dd8e38c96c664023e6c7da7a42b1e07102d39ad0b3738228e6e11f2fe725e')
        cache.validate_metadata(self.pin, self.run, self.artifact, self.now)

    def test_previous156_run_cannot_be_selected_for157(self):
        with self.assertRaisesRegex(cache.CacheMiss, 'run_id_mismatch'):
            cache.load_manifest('windows', 'x64', 41098495420, root=LEGACY157_ROOT)

    def test_incomplete_or_wrong_revision_donor_is_not_a_completed157_snapshot(self):
        for change in [{'status':'in_progress', 'conclusion':None},
                       {'head_sha':'8492884eb30fdd9417ea7816aa92def805c97c74'},
                       {'conclusion':'failure'}]:
            with self.subTest(change=change), self.assertRaisesRegex(cache.CacheMiss, 'untrusted_run'):
                cache.validate_metadata(self.pin, {**self.run, **change}, self.artifact, self.now)

    def test157_artifact_expiry_digest_and_provenance_remain_mandatory(self):
        for change in [{'expired':True}, {'digest':'sha256:'+'0'*64},
                       {'expires_at':'2026-11-06T00:00:00Z'}, {'size_in_bytes':1}]:
            with self.subTest(change=change), self.assertRaises(cache.CacheMiss):
                cache.validate_metadata(self.pin, self.run, {**self.artifact, **change}, self.now)


if __name__=='__main__':unittest.main()
