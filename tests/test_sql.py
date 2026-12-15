import pytest_asyncio

from pwdgrpd.database import EntryNotFound, SqlDatabase, SqliteDriver
from pwdgrpd.models import GrpEntry, PwdEntry
import pytest


@pytest.mark.asyncio
class TestSql(object):
	DB = '/tmp/pwdgrpd-test/db.sqlite'

	@pytest_asyncio.fixture(autouse=True)
	async def setup_method(self):
		self.sqlite_db = SqlDatabase(await SqliteDriver.connect(self.DB))
		try:
			yield
		finally:
			await self.sqlite_db.close()

	async def test_getpwnam(self):
		u = await self.sqlite_db.getpwnam('eve')
		assert isinstance(u, PwdEntry)
		assert u.pw_uid == 5002

	async def test_getpwnam_nonexist(self):
		with pytest.raises(EntryNotFound):
			await self.sqlite_db.getpwnam('non-exist')

	async def test_getpwuid(self):
		u = await self.sqlite_db.getpwuid(5000)
		assert isinstance(u, PwdEntry)
		assert u.pw_name == 'alice'

	async def test_getpwuid_nonexist(self):
		with pytest.raises(EntryNotFound):
			await self.sqlite_db.getpwuid(2000)

	async def test_getpwall(self):
		u = await self.sqlite_db.getpwall()
		assert set([i.pw_name for i in u]) == set(['alice', 'bob', 'malloy', 'eve'])

	async def test_getgrnam(self):
		g = await self.sqlite_db.getgrnam('foo')
		assert isinstance(g, GrpEntry)
		assert set(g.gr_mem) == set(['alice', 'bob'])

	async def test_getgrnam_nonexist(self):
		with pytest.raises(EntryNotFound):
			await self.sqlite_db.getgrnam('non-exist')

	async def test_getgrgid(self):
		g = await self.sqlite_db.getgrgid(7001)
		assert isinstance(g, GrpEntry)
		assert g.gr_name == 'bar'

	async def test_getgrgid_nonexist(self):
		with pytest.raises(EntryNotFound):
			await self.sqlite_db.getgrgid(3000)

	async def test_getgrall(self):
		g = await self.sqlite_db.getgrall()
		assert set([i.gr_name for i in g]) == set(['alice', 'bob', 'malloy', 'eve', 'foo', 'bar', 'boo'])

	async def test_initgroups(self):
		m = await self.sqlite_db.getgrouplist('alice')
		assert set([i.gr_name for i in m]) == set(['foo', 'boo'])

	async def test_initgroups_nonexist(self):
		with pytest.raises(EntryNotFound):
			await self.sqlite_db.getgrouplist('non-exist')

	async def test_export_passwd(self):
		assert 'bob:x:5001:5001:Bob\'s Account:/home/bob:/usr/bin/bash' in (await self.sqlite_db.getpwnam('bob')).to_passwd()

	async def test_export_group(self):
		assert 'bar:x:7001:bob,eve' in (await self.sqlite_db.getgrnam('bar')).to_group()
