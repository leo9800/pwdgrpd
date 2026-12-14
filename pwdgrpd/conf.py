from functools import reduce
from operator import or_
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Annotated, List, Literal

class SourceConfig(BaseModel): pass

class JsonSourceConfig(SourceConfig):
	type: Literal['json']
	file: str = Field(...)

class RawSourceConfig(SourceConfig):
	type: Literal['raw']
	passwd_file: str = Field(...)
	group_file: str = Field(...)

class SqliteSourceConfig(SourceConfig):
	type: Literal['sqlite']
	file: str = Field(...)

class PostgresSourceConfig(SourceConfig):
	type: Literal['postgres']
	dsn: str = Field(...)

Source = Annotated[reduce(or_, SourceConfig.__subclasses__()), Field(discriminator='type')]

class Config(BaseSettings):
	model_config = SettingsConfigDict(
		env_nested_delimiter='__',
		env_prefix='PWDGRPD_',
		env_file='.env',
		env_file_encoding='utf-8',
		extra='ignore',
	)

	host: str = Field('0.0.0.0')
	port: int = Field(8000)
	workers: int = Field(1)
	source: Source = Field(...)
	allow_enumeration: bool = Field(False)
	proxy_headers: bool = Field(False)
	forwarded_allow_ips: List[str] | str | None = Field('127.0.0.1') 

config = Config() # pyright: ignore[reportCallIssue]
