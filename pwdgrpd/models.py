from pydantic import BaseModel, Field
from typing import Dict, List, Self


class PwdEntry(BaseModel):
	pw_name: str
	pw_passwd: str = Field(default='x')
	pw_uid: int = Field(ge=0)
	pw_gid: int = Field(ge=0)
	pw_gecos: str
	pw_dir: str
	pw_shell: str

	@classmethod
	def from_passwd(cls, i: str) -> Self:
		p = i.split(':')
		assert len(p) == 7, f'invalid passwd entry: must be 7 fields, got {len(p)}'
		return cls(
			pw_name=p[0],
			pw_passwd=p[1],
			pw_uid=int(p[2]),
			pw_gid=int(p[3]),
			pw_gecos=p[4],
			pw_dir=p[5],
			pw_shell=p[6],
		)

	def to_passwd(self) -> str:
		return f'{self.pw_name}:{self.pw_passwd}:{self.pw_uid}:{self.pw_gid}:{self.pw_gecos}:{self.pw_dir}:{self.pw_shell}'

class GrpEntry(BaseModel):
	gr_name: str
	gr_passwd: str = Field(default='x')
	gr_gid: int = Field(ge=0)
	gr_mem: List[str]

	@classmethod
	def from_group(cls, i: str) -> Self:
		p = i.split(':')
		assert len(p) == 4, f'invalid group entry: must be 7 fields, got {len(p)}'
		return cls(
			gr_name=p[0],
			gr_passwd=p[1],
			gr_gid=int(p[2]),
			gr_mem=[] if p[3] == '' else p[3].split(','),
		)

	def to_group(self) -> str:
		return f'{self.gr_name}:{self.gr_passwd}:{self.gr_gid}:{','.join(self.gr_mem)}'

class GrpRef(BaseModel):
	gr_name: str
	gr_gid: int = Field(ge=0)