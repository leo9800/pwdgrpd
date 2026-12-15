from pwdgrpd.database import EntryNotFound, FileDatabase
from pwdgrpd.models import GrpEntry, PwdEntry
import pytest


@pytest.mark.asyncio
class TestFile(object):
	ROOT = '/tmp/pwdgrpd-test'

	def setup_method(self, test_method):
		self.filedb = FileDatabase.from_passwd_group(
			f'{self.ROOT}/passwd',
			f'{self.ROOT}/group',
		)
		with open(f'{self.ROOT}/db.json', 'r') as f:
			self.jsondb = FileDatabase.model_validate_json(f.read())

	def teardown_method(self, test_method):
		del(self.filedb, self.jsondb)

	async def test_getpwnam(self):
		u1 = await self.filedb.getpwnam('eve')
		u2 = await self.jsondb.getpwnam('eve')
		assert isinstance(u1, PwdEntry)
		assert isinstance(u2, PwdEntry)
		assert u1.pw_uid == 5002
		assert u2.pw_uid == 5002

	async def test_getpwnam_nonexist(self):
		with pytest.raises(EntryNotFound):
			await self.filedb.getpwnam('non-exist')
		with pytest.raises(EntryNotFound):
			await self.jsondb.getpwnam('non-exist')

	async def test_getpwuid(self):
		u1 = await self.filedb.getpwuid(5000)
		u2 = await self.jsondb.getpwuid(5000)
		assert isinstance(u1, PwdEntry)
		assert isinstance(u2, PwdEntry)
		assert u1.pw_name == 'alice'
		assert u2.pw_name == 'alice'

	async def test_getpwuid_nonexist(self):
		with pytest.raises(EntryNotFound):
			await self.filedb.getpwuid(2000)
		with pytest.raises(EntryNotFound):
			await self.jsondb.getpwuid(2000)

	async def test_getpwall(self):
		u1 = await self.filedb.getpwall()
		u2 = await self.jsondb.getpwall()
		assert set([i.pw_name for i in u1]) == set(['alice', 'bob', 'malloy', 'eve'])
		assert set([i.pw_name for i in u2]) == set(['alice', 'bob', 'malloy', 'eve'])

	async def test_getgrnam(self):
		g1 = await self.filedb.getgrnam('foo')
		g2 = await self.jsondb.getgrnam('foo')
		assert isinstance(g1, GrpEntry)
		assert isinstance(g2, GrpEntry)
		assert set(g1.gr_mem) == set(['alice', 'bob'])
		assert set(g2.gr_mem) == set(['alice', 'bob'])

	async def test_getgrnam_nonexist(self):
		with pytest.raises(EntryNotFound):
			await self.filedb.getgrnam('non-exist')
		with pytest.raises(EntryNotFound):
			await self.jsondb.getgrnam('non-exist')

	async def test_getgrgid(self):
		g1 = await self.filedb.getgrgid(7001)
		g2 = await self.jsondb.getgrgid(7001)
		assert isinstance(g1, GrpEntry)
		assert isinstance(g2, GrpEntry)
		assert g1.gr_name == 'bar'
		assert g2.gr_name == 'bar'

	async def test_getgrgid_nonexist(self):
		with pytest.raises(EntryNotFound):
			await self.filedb.getgrgid(3000)
		with pytest.raises(EntryNotFound):
			await self.jsondb.getgrgid(3000)

	async def test_getgrall(self):
		g1 = await self.filedb.getgrall()
		g2 = await self.jsondb.getgrall()
		assert set([i.gr_name for i in g1]) == set(['alice', 'bob', 'malloy', 'eve', 'foo', 'bar', 'boo'])
		assert set([i.gr_name for i in g2]) == set(['alice', 'bob', 'malloy', 'eve', 'foo', 'bar', 'boo'])

	async def test_initgroups(self):
		m1 = await self.filedb.getgrouplist('alice')
		m2 = await self.jsondb.getgrouplist('alice')
		assert set([i.gr_name for i in m1]) == set(['foo', 'boo'])
		assert set([i.gr_name for i in m2]) == set(['foo', 'boo'])

	async def test_initgroups_nonexist(self):
		with pytest.raises(EntryNotFound):
			await self.filedb.getgrouplist('non-exist')
		with pytest.raises(EntryNotFound):
			await self.jsondb.getgrouplist('non-exist')

	async def test_export_passwd(self):
		assert 'bob:x:5001:5001:Bob\'s Account:/home/bob:/usr/bin/bash' in (await self.filedb.getpwnam('bob')).to_passwd()
		assert 'bob:x:5001:5001:Bob\'s Account:/home/bob:/usr/bin/bash' in (await self.jsondb.getpwnam('bob')).to_passwd()

	async def test_export_group(self):
		assert 'bar:x:7001:bob,eve' in (await self.filedb.getgrnam('bar')).to_group()
		assert 'bar:x:7001:bob,eve' in (await self.jsondb.getgrnam('bar')).to_group()
