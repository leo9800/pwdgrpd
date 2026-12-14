#!/bin/sh

{
	cd "$(dirname "$(readlink -f "$0")")";
	rm ./coverage/ -rf;
	rm /tmp/pwdgrpd-test -rf;
	mkdir /tmp/pwdgrpd-test;
	cp ./tests/{passwd,group,db.json} /tmp/pwdgrpd-test -p;
	sqlite3 /tmp/pwdgrpd-test/db.sqlite < ./pwdgrpd.sql
	sqlite3 /tmp/pwdgrpd-test/db.sqlite < ./tests/db.sql
	PYTHONPATH=fsh/:tests/ pytest \
		--cov-report html:coverage/ \
		--cov=pwdgrpd.models \
		--cov=pwdgrpd.database \
		./tests/;
	rm /tmp/pwdgrpd-test -rf
}