from functools import cached_property

import aiosqlite
import asyncpg
from pydantic import BaseModel, computed_field
from pwdgrpd.models import GrpEntry, PwdEntry
from typing import Any, Dict, List, Mapping, Protocol, Self


type Row = Mapping[str, Any]

class EntryNotFound(LookupError): pass

class Database(Protocol):
	async def getpwnam(self, nam: str) -> PwdEntry: ...
	async def getpwuid(self, uid: int) -> PwdEntry: ...
	async def getgrnam(self, nam: str) -> GrpEntry: ...
	async def getgrgid(self, gid: int) -> GrpEntry: ...
	async def getpwall(self) -> List[PwdEntry]: ...
	async def getgrall(self) -> List[GrpEntry]: ...
	async def initgroups(self, nam: str) -> List[GrpEntry]: ...
	async def close(self) -> None: ...

class SqlDriver(Protocol):
	placeholder: str
	async def fetch1(self, q: str, *args: Any) -> Row | None: ...
	async def fetchn(self, q: str, *args: Any) -> List[Row]: ...
	async def close(self) -> None: ...

class PostgresDriver(SqlDriver):
	placeholder = '$1'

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
			return dict(r) if r is not None else None

	async def fetchn(self, q: str, *args: Any) -> List[Row]:
		async with self.conn.execute(q, args) as c:
			return [dict(r) for r in await c.fetchall()]

	async def close(self) -> None:
		await self.conn.close()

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

	async def initgroups(self, nam: str) -> List[GrpEntry]:
		if nam not in self.member_of:
			raise EntryNotFound
		return self.member_of[nam]

	@computed_field
	@cached_property
	def member_of(self) -> Dict[str, List[GrpEntry]]:
		d = {i.pw_name: [] for i in self.pwd}
		for i in self.grp:
			for j in i.gr_mem:
				d[j].append(i)
		return d

class SqlDatabase(Database):
	PW_SELECT = '''
-- sql
SELECT
	name AS pw_name,
	passwd AS pw_passwd,
	uid AS pw_uid,
	gid AS pw_gid,
	gecos AS pw_gecos,
	dir AS pw_dir,
	shell AS pw_shell
FROM users
'''

	def __init__(self, driver: SqlDriver):
		self.driver = driver

	async def getpwnam(self, nam: str) -> PwdEntry:
		r = await self.driver.fetch1(f'{self.PW_SELECT} WHERE name = {self.driver.placeholder}', nam)
		if r is None:
			raise EntryNotFound
		return PwdEntry.model_validate(r)

	async def getpwuid(self, uid: int) -> PwdEntry:
		r = await self.driver.fetch1(f'{self.PW_SELECT} WHERE uid = {self.driver.placeholder}', uid)
		if r is None:
			raise EntryNotFound
		return PwdEntry.model_validate(r)

	async def getgrnam(self, nam: str) -> GrpEntry:
		raise NotImplementedError

	async def getgrgid(self, gid: int) -> GrpEntry:
		raise NotImplementedError

	async def getpwall(self) -> List[PwdEntry]:
		r = await self.driver.fetchn(f'{self.PW_SELECT} ORDER BY uid ASC')
		return [PwdEntry.model_validate(i) for i in r]

	async def getgrall(self) -> List[GrpEntry]:
		raise NotImplementedError

	async def initgroups(self, nam: str) -> List[GrpEntry]:
		raise NotImplementedError

	async def close(self) -> None:
		await self.driver.close()