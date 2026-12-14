INSERT INTO users("name", passwd, "uid", "gid", gecos, dir, shell) VALUES
('alice', 'x', 5000, 5000, '', '/home/alice', '/usr/bin/bash'),
('bob', 'x', 5001, 5001, 'Bob''s Account', '/home/bob', '/usr/bin/bash'),
('eve', 'x', 5002, 5002, '', '/home/eve', '/usr/bin/zsh'),
('malloy', 'x', 5003, 5003, 'Bad guy', '/tmp/malloy', '/usr/bin/sh');

INSERT INTO groups("name", passwd, "gid") VALUES
('alice', 'x', 5000),
('bob', 'x', 5001),
('eve', 'x', 5002),
('malloy', 'x', 5003),
('foo', 'x', 7000),
('bar', 'x', 7001),
('boo', 'x', 7002);

INSERT INTO membership("uid", "gid") VALUES
(5000, 7000),
(5001, 7000),
(5001, 7001),
(5002, 7001),
(5000, 7002),
(5001, 7002),
(5003, 7002);