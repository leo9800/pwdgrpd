import uvicorn
from aiofiles import open
from contextlib import asynccontextmanager
from importlib.metadata import PackageNotFoundError, version
from fastapi import FastAPI, HTTPException, Path, Query, status
from fastapi.responses import PlainTextResponse
from pwdgrpd.conf import JsonSourceConfig, PostgresSourceConfig, RawSourceConfig, SqliteSourceConfig, config
from pwdgrpd.database import Database, EntryNotFound, FileDatabase, PostgresDriver, SqlDatabase, SqliteDriver
from pwdgrpd.models import GrpEntry, PwdEntry
from typing import Annotated, List, Literal


db: Database
try: app_version = version('pwdgrpd')
except PackageNotFoundError: app_version = '0.0.0-dev'

@asynccontextmanager
async def lifespan(app: FastAPI):
	global db
	if isinstance(config.source, JsonSourceConfig):
		async with open(config.source.file, 'r', encoding='utf-8') as f:
			db = FileDatabase.model_validate_json(await f.read())
	if isinstance(config.source, RawSourceConfig):
		db = FileDatabase.from_passwd_group(config.source.passwd_file, config.source.group_file)
	if isinstance(config.source, SqliteSourceConfig):
		db = SqlDatabase(await SqliteDriver.connect(config.source.file))
	if isinstance(config.source, PostgresSourceConfig):
		db = SqlDatabase(await PostgresDriver.connect(config.source.dsn))
	yield
	del(db)

app = FastAPI(title='pwdgrpd', description='RESTful passwd & group server (pwd-grp-daemon)', lifespan=lifespan, version=app_version)
ret_type = Annotated[Literal['json', 'raw'], Query()]

@app.get('/getpwall', summary='Get all passwd entries', response_model=List[PwdEntry] | str)
async def getpwall(t: ret_type = 'json') -> List[PwdEntry] | PlainTextResponse:
	if not config.allow_enumeration: raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail='enumerating is not allowed on this server')
	r = await db.getpwall()
	return PlainTextResponse('\n'.join([i.to_passwd() for i in r])) if t == 'raw' else r

@app.get('/getpwnam/{name}', summary='Get passwd entry by name', response_model=PwdEntry | str)
async def getpwnam(name: Annotated[str, Path()], t: ret_type = 'json') -> PwdEntry | PlainTextResponse:
	try: r = await db.getpwnam(name)
	except EntryNotFound: raise HTTPException(status.HTTP_404_NOT_FOUND, f'no user named {name} found')
	else: return PlainTextResponse(r.to_passwd()) if t == 'raw' else r

@app.get('/getpwuid/{uid}', summary='Get passwd entry by uid', response_model=PwdEntry | str)
async def getpwuid(uid: Annotated[int, Path()], t: ret_type = 'json') -> PwdEntry | PlainTextResponse:
	try: r = await db.getpwuid(uid)
	except EntryNotFound: raise HTTPException(status.HTTP_404_NOT_FOUND, f'no user with uid {uid} found')
	else: return PlainTextResponse(r.to_passwd()) if t == 'raw' else r

@app.get('/getgrall', summary='Get all group entries', response_model=List[GrpEntry] | str)
async def getgrall(t: ret_type = 'json') -> List[GrpEntry] | PlainTextResponse:
	if not config.allow_enumeration: raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail='enumerating is not allowed on this server')
	r = await db.getgrall()
	return PlainTextResponse('\n'.join([i.to_group() for i in r])) if t == 'raw' else r

@app.get('/getgrnam/{name}', summary='Get group entry by name', response_model=GrpEntry | str)
async def getgrnam(name: Annotated[str, Path()], t: ret_type = 'json') -> GrpEntry | PlainTextResponse:
	try: r = await db.getgrnam(name)
	except EntryNotFound: raise HTTPException(status.HTTP_404_NOT_FOUND, f'no group named {name} found')
	else: return PlainTextResponse(r.to_group()) if t == 'raw' else r

@app.get('/getgrgid/{gid}', summary='Get group entry by gid', response_model=GrpEntry | str)
async def getgrgid(gid: Annotated[int, Path()], t: ret_type = 'json') -> GrpEntry | PlainTextResponse:
	try: r = await db.getgrgid(gid)
	except EntryNotFound: raise HTTPException(status.HTTP_404_NOT_FOUND, f'no group with gid {gid} found')
	else: return PlainTextResponse(r.to_group()) if t == 'raw' else r

@app.get('/getgrouplist/{name}', summary='Get additional groups names by user name', response_model=List[int] | List[str] | str)
@app.get('/initgroups/{name}', summary='Get additional groups names by user name', response_model=List[int] | List[str] | str, deprecated=True)
async def getgrouplist(name: Annotated[str, Path()], t: ret_type = 'json', b: Annotated[Literal['nam', 'gid'], Query()] = 'nam') -> List[int] | List[str] | PlainTextResponse:
	try:
		r = [i.gr_name for i in await db.getgrouplist(name)] if b == 'nam' else [i.gr_gid for i in await db.getgrouplist(name)]
		return PlainTextResponse(','.join([str(i) for i in r])) if t == 'raw' else r
	except Exception as e: raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))

def run():
	uvicorn.run(
		'pwdgrpd.main:app',
		host=config.host,
		port=config.port,
		workers=config.workers,
		proxy_headers=config.proxy_headers,
		forwarded_allow_ips=config.forwarded_allow_ips,
	)

if __name__ == '__main__': run()
