CREATE TABLE users (
    "name" TEXT NOT NULL UNIQUE CHECK ("name" <> ''),
    passwd TEXT NOT NULL DEFAULT 'x',
    "uid" BIGINT NOT NULL PRIMARY KEY CHECK ("uid" >= 0),
    "gid" BIGINT NOT NULL CHECK ("gid" >= 0),
    gecos TEXT NOT NULL DEFAULT '',
    dir TEXT NOT NULL DEFAULT '',
    shell TEXT NOT NULL DEFAULT ''
);

CREATE TABLE groups (
    "name" TEXT NOT NULL UNIQUE CHECK ("name" <> ''),
    "gid" BIGINT NOT NULL PRIMARY KEY CHECK ("gid" >= 0),
    passwd TEXT NOT NULL DEFAULT 'x'
);

CREATE TABLE membership (
    "uid" BIGINT NOT NULL REFERENCES users("uid") ON DELETE CASCADE,
    "gid" BIGINT NOT NULL REFERENCES groups("gid") ON DELETE CASCADE,
    PRIMARY KEY ("uid", "gid")
);

CREATE INDEX idx_group_user ON membership ("gid", "uid");
