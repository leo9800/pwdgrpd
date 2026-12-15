import json

import aiosqlite
import asyncpg
from functools import cached_property
from pwdgrpd.models import GrpEntry, GrpRef, PwdEntry
from pydantic import BaseModel, computed_field
from typing import Any, Dict, List, Mapping, Self


type Row = Mapping[str, Any]

class EntryNotFound(LookupError): pass

class Database:
	async def getpwnam(self, nam: str) -> PwdEntry: ...
	async def getpwuid(self, uid: int) -> PwdEntry: ...
	async def getgrnam(self, nam: str) -> GrpEntry: ...
	async def getgrgid(self, gid: int) -> GrpEntry: ...
	async def getpwall(self) -> List[PwdEntry]: ...
	async def getgrall(self) -> List[GrpEntry]: ...
	async def getgrouplist(self, nam: str) -> List[GrpRef]: ...
	async def close(self) -> None: ...

class SqlDriver:
	placeholder: str
	group_members: str
	async def fetch1(self, q: str, *args: Any) -> Row | None: ...
	async def fetchn(self, q: str, *args: Any) -> List[Row]: ...
	async def close(self) -> None: ...

class PostgresDriver(SqlDriver):
	placeholder = '$1'
	group_members = f'''
COALESCE(
	ARRAY_AGG(u.name ORDER BY m.uid) FILTER (WHERE u.uid IS NOT NULL),
	ARRAY[]::TEXT
)
	'''

	def __init__(self, pool: asyncpg.Pool):
		self.pool = pool

	@classmethod
	async def connect(cls, dsn: str):
		pool = await asyncpg.create_pool(dsn, min_size=1)
		return cls(pool)

	async def fetch1(self, q: str, *args: Any) -> Row | None:
		return await self.pool.fetchrow(q, *args)

	async def fetchn(self, q: str, *args: Any) -> List[Row]:
		return await self.pool.fetch(q, *args)

	async def close(self) -> None:
		await self.pool.close()

class SqliteDriver(SqlDriver):
	placeholder = '?'
	group_members = f'''
json_group_array(u.name ORDER BY m.uid) FILTER (WHERE u.uid IS NOT NULL)
	'''

	def __init__(self, conn: aiosqlite.Connection) -> None:
		self.conn = conn

	@classmethod
	async def connect(cls, path: str):
		conn = await aiosqlite.connect(path)
		conn.row_factory = aiosqlite.Row
		await conn.execute('PRAGMA foreign_keys = ON')
		return cls(conn)

	async def fetch1(self, q: str, *args: Any) -> Row | None:
		async with self.conn.execute(q, args) as c:
			r = await c.fetchone()
			return self._decode_row(r) if r is not None else None

	async def fetchn(self, q: str, *args: Any) -> List[Row]:
		async with self.conn.execute(q, args) as c:
			return[self._decode_row(r) for r in await c.fetchall()]

	async def close(self) -> None:
		await self.conn.close()

	@staticmethod
	def _decode_row(row) -> Row:
		r = dict(row)
		if 'gr_mem' in r:
			r['gr_mem'] = json.loads(r['gr_mem'])
		return r

class FileDatabase(Database, BaseModel):
	pwd: List[PwdEntry]
	grp: List[GrpEntry]

	@classmethod
	def from_passwd_group(cls, p: str, g: str) -> Self:
		with open(p, 'r', encoding='utf-8') as f:
			pwd = [PwdEntry.from_passwd(i.strip()) for i in f]
		with open(g, 'r', encoding='utf-8') as f:
			grp = [GrpEntry.from_group(i.strip()) for i in f]
		return cls(pwd=pwd, grp=grp)

	async def getpwnam(self, nam: str) -> PwdEntry:
		for i in self.pwd:
			if i.pw_name == nam:
				return i
		raise EntryNotFound

	async def getpwuid(self, uid: int) -> PwdEntry:
		for i in self.pwd:
			if i.pw_uid == uid:
				return i
		raise EntryNotFound

	async def getgrnam(self, nam: str) -> GrpEntry:
		for i in self.grp:
			if i.gr_name == nam:
				return i
		raise EntryNotFound

	async def getgrgid(self, gid: int) -> GrpEntry:
		for i in self.grp:
			if i.gr_gid == gid:
				return i
		raise EntryNotFound

	async def getpwall(self) -> List[PwdEntry]:
		return self.pwd

	async def getgrall(self) -> List[GrpEntry]:
		return self.grp

	async def getgrouplist(self, nam: str) -> List[GrpRef]:
		if nam not in self.member_of:
			raise EntryNotFound
		return self.member_of[nam]

	@computed_field
	@cached_property
	def member_of(self) -> Dict[str, List[GrpRef]]:
		d = {i.pw_name: [] for i in self.pwd}
		for i in self.grp:
			for j in i.gr_mem:
				d[j].append(GrpRef.model_validate(i, from_attributes=True))
		return d

class SqlDatabase(Database):
	def __init__(self, driver: SqlDriver):
		self.driver = driver

	async def getpwnam(self, nam: str) -> PwdEntry:
		r = await self.driver.fetch1(f'''
SELECT
	name AS pw_name,
	passwd AS pw_passwd,
	uid AS pw_uid,
	gid AS pw_gid,
	gecos AS pw_gecos,
	dir AS pw_dir,
	shell AS pw_shell
FROM users
WHERE name = {self.driver.placeholder}
		''', nam)
		if r is None:
			raise EntryNotFound
		return PwdEntry.model_validate(r)

	async def getpwuid(self, uid: int) -> PwdEntry:
		r = await self.driver.fetch1(f'''
SELECT
	name AS pw_name,
	passwd AS pw_passwd,
	uid AS pw_uid,
	gid AS pw_gid,
	gecos AS pw_gecos,
	dir AS pw_dir,
	shell AS pw_shell
FROM users
WHERE uid = {self.driver.placeholder}
		''', uid)
		if r is None:
			raise EntryNotFound
		return PwdEntry.model_validate(r)

	async def getgrnam(self, nam: str) -> GrpEntry:
		r = await self.driver.fetch1(f'''
SELECT
	g.name AS gr_name,
	g.passwd AS gr_passwd,
	g.gid AS gr_gid,
	{self.driver.group_members} AS gr_mem
FROM groups AS g
LEFT JOIN membership AS m ON g.gid=m.gid
LEFT JOIN users AS u ON m.uid=u.uid
WHERE g.name = {self.driver.placeholder}
GROUP BY g.gid, g.name, g.passwd
		''', nam)
		if r is None:
			raise EntryNotFound
		return GrpEntry.model_validate(r)

	async def getgrgid(self, gid: int) -> GrpEntry:
		r = await self.driver.fetch1(f'''
SELECT
	g.name AS gr_name,
	g.passwd AS gr_passwd,
	g.gid AS gr_gid,
	{self.driver.group_members} AS gr_mem
FROM groups AS g
LEFT JOIN membership AS m ON g.gid=m.gid
LEFT JOIN users AS u ON m.uid=u.uid
WHERE g.gid = {self.driver.placeholder}
GROUP BY g.gid, g.name, g.passwd
		''', gid)
		if r is None:
			raise EntryNotFound
		return GrpEntry.model_validate(r)

	async def getpwall(self) -> List[PwdEntry]:
		r = await self.driver.fetchn('''
SELECT
	name AS pw_name,
	passwd AS pw_passwd,
	uid AS pw_uid,
	gid AS pw_gid,
	gecos AS pw_gecos,
	dir AS pw_dir,
	shell AS pw_shell
FROM users
ORDER BY uid ASC
		''')
		return [PwdEntry.model_validate(i) for i in r]

	async def getgrall(self) -> List[GrpEntry]:
		r = await self.driver.fetchn(f'''
SELECT
	g.name AS gr_name,
	g.passwd AS gr_passwd,
	g.gid AS gr_gid,
	{self.driver.group_members} AS gr_mem
FROM groups AS g
LEFT JOIN membership AS m ON g.gid=m.gid
LEFT JOIN users AS u ON m.uid=u.uid
GROUP BY g.gid, g.name, g.passwd
ORDER BY g.gid ASC
		''')
		return [GrpEntry.model_validate(i) for i in r]

	async def getgrouplist(self, nam: str) -> List[GrpRef]:
		if await self.driver.fetch1(f'SELECT 1 FROM users AS u where u.name = {self.driver.placeholder}', nam) is None:
			raise EntryNotFound
		r = await self.driver.fetchn(f'''
SELECT g.name AS gr_name, g.gid AS gr_gid
FROM users AS u
LEFT JOIN membership AS m ON u.uid=m.uid
LEFT JOIN groups AS g ON m.gid=g.gid
WHERE u.name = {self.driver.placeholder}
ORDER BY g.gid
		''', nam)
		return [GrpRef.model_validate(i) for i in r]

	async def close(self) -> None:
		await self.driver.close()