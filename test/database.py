#!/usr/bin/python

# SPDX-License-Identifier: LGPL-2.1-only

# The database user is created by `./bootstrap.sh --mysql`. To look in:
# mysql -h 127.0.0.1 -u gbtcp -D gbtcp

# show tables;
# mysql -D gbtcp -e 'select * from socket_test;'
# select * from socket_netstat_bsd_tcp\G;
#
# delete from socket_test where pps = 0;
# mysql -D gbtcp -e 'delete from socket_test where id in (2, 3);'
# delete from socket_test where id between 4 and 8;
#
# mysql -D gbtcp -e 'drop database gbtcp'
# mysql -D gbtcp -e 'drop table socket_netstat_bsd_arp,socket_netstat_bsd_ip;'

from enum import Enum
import mysql.connector

from common import *

# Created by `./bootstrap.sh --mysql`, with access to the gbtcp* databases
# only and without a password: the server listens on 127.0.0.1 only
DB_HOST = "127.0.0.1"
DB_USER = "gbtcp"

def _connect(**kwargs):
    return mysql.connector.connect(host=DB_HOST, user=DB_USER, **kwargs)

class Database:
    unique = [
            ["tags", "varchar(64)"],
            ["test", "varchar(32)"],
            ["git", "varchar(40)"],
            ["driver", "varchar(32)"],
            ["cpus", "int"],
        ]

    # Whether the MySQL server is there to connect to
    @staticmethod
    def exists():
        try:
            _connect().close()
            return True
        except mysql.connector.Error:
            return False

    # `prefix` names the benchmark's tables: <prefix>_test, <prefix>_netstat_*
    def __init__(self, db="gbtcp", address="", prefix="socket"):
        self.prefix = prefix
        self.test_table = prefix + "_test"
        self.sql_conn = None
        self.sql_conn = _connect()
        self.execute("create database if not exists %s" % db)
        self.sql_conn.close()
        self.sql_conn = _connect(database=db)

    def __del__(self):
        if self.sql_conn != None:
            self.sql_conn.close()
            self.sql_conn = None

    def create_test_table(self):
        columns = unique = "" 

        for field in self.unique:
            if columns:
                columns += ", "
                unique += ", "
            columns += field[0] + " " + field[1]
            unique += field[0]
        columns += ", `load` int"
        columns += ", `pps` int"
        columns += ", `bps` bigint"

        sql_cursor = self.execute("create table if not exists %s ("
                "id int auto_increment,"
                "%s,"
                "primary key(id),"
                "unique key(%s)"
                ")" % (self.test_table, columns, unique))
        sql_cursor.close()

    def execute(self, cmd, *args):
        try:
            sql_cursor = self.sql_conn.cursor(buffered = True)
            sql_cursor.execute(cmd, *args);
        except mysql.connector.errors.ProgrammingError as exc:
            raise RuntimeError("mysql query '%s' failed" % cmd) from exc
        return sql_cursor

    def commit(self):
        self.sql_conn.commit()

    def fetchid(self, sql_cursor):
        rows = sql_cursor.fetchone()
        assert(rows != None)
        assert(len(rows) == 1)
        assert(type(rows[0]) == int)
        return int(rows[0])

    def fetch_pps(self, sql_cursor):
        rows = sql_cursor.fetchone()
        if rows == None:
            return None
        assert(len(rows) == 2)
        assert(type(rows[0]) == int)
        assert(type(rows[1]) == int)
        return int(rows[0]), int(rows[1])

    def insert_into_test(self, tags, test, git, driver, cpus, load, pps, bps):
        self.create_test_table()

        fields = locals()

        where = keys = values = ""

        for uq in self.unique:
            key = uq[0]
            value = fields[key]

            if where:
                where += " and "
                values += ", "
                keys += ", "
            
            if type(value) == int:
                s = str(value)
            else:
                s = '"' + value + '"'

            where += key + "=" + s
            values += s
            keys += key

        keys += ", `load`"
        keys += ", `pps`"
        keys += ", `bps`"

        values += ", %s" % str(load)
        values += ", %s" % str(pps)
        values += ", %s" % str(bps)

        cmd = ("insert into %s (%s) select %s where not exists (select 1 from %s where %s)"
                % (self.test_table, keys, values, self.test_table, where))
        sql_cursor = self.execute(cmd)
        sql_cursor.close()

        cmd = "select id from %s where %s" % (self.test_table, where)
        sql_cursor = self.execute(cmd)
        self.commit()
        test_id = self.fetchid(sql_cursor)
        sql_cursor.close()

        return test_id

    def select_pps_from_test(self, tags, test, git, driver, cpus):
        self.create_test_table()

        fields = locals()

        where = ""

        for uq in self.unique:
            key = uq[0]
            value = fields[key]
            if where:
                where += " and "
            if type(value) == int:
                s = str(value)
            else:
                s = '"' + value + '"'

            where += key + "=" + s

        cmd = f"select pps, bps from {self.test_table} where {where}"
        sql_cursor = self.execute(cmd)
        self.commit()
        pps = self.fetch_pps(sql_cursor)
        sql_cursor.close()

        return pps

    # The git values in the benchmarks' tables that `commit`, a short or the
    # full hash, names. Old rows hold only the first 8 digits of the hash
    def find_git(self, commit):
        sql_cursor = self.execute("show tables")
        tables = []
        for row in sql_cursor.fetchall():
            # The connector returns the names as bytearray
            table = row[0]
            if isinstance(table, (bytes, bytearray)):
                table = table.decode()
            if table.endswith("_test"):
                tables.append(table)
        sql_cursor.close()

        found = set()
        for table in tables:
            cmd = (f"select distinct git from {table} where git like %s or "
                "(char_length(git) >= 7 and %s like concat(git, %s))")
            sql_cursor = self.execute(cmd, (commit + "%", commit, "%"))
            found.update(row[0] for row in sql_cursor.fetchall())
            sql_cursor.close()

        return sorted(found)

    # Named commits the benchmarks compare to: `baseline` is the one CI plots
    # against. Not a benchmark's table: it serves them all
    BASELINE_TABLE = "baseline"

    def create_baseline_table(self):
        sql_cursor = self.execute(f"create table if not exists "
            f"{self.BASELINE_TABLE} ("
            "name varchar(32) primary key, "
            "git varchar(40) not null, "
            "updated timestamp default current_timestamp "
            "on update current_timestamp)")
        sql_cursor.close()

    def set_baseline(self, git, name="baseline"):
        self.create_baseline_table()
        sql_cursor = self.execute(f"insert into {self.BASELINE_TABLE} "
            "(name, git) values (%s, %s) "
            "on duplicate key update git = values(git)", (name, git))
        sql_cursor.close()
        self.commit()

    # The commit, or None
    def get_baseline(self, name="baseline"):
        self.create_baseline_table()
        sql_cursor = self.execute(f"select git from {self.BASELINE_TABLE} "
            "where name = %s", (name,))
        row = sql_cursor.fetchone()
        sql_cursor.close()
        return None if row == None else row[0]

    # [(name, git, updated)]
    def get_baselines(self):
        self.create_baseline_table()
        sql_cursor = self.execute(f"select name, git, updated from "
            f"{self.BASELINE_TABLE} order by name")
        rows = sql_cursor.fetchall()
        sql_cursor.close()
        return rows

    def get_columns(self, table):
        cmd = "show columns from %s" % table

        columns = []
        sql_cursor = self.execute(cmd)
        while True:
            rows = sql_cursor.fetchone()
            if rows == None:
                break
            columns.append(rows[0])

        sql_cursor.close()

        return columns

    def is_table_exists(self, table):
        cmd = "show tables like '%s'" % table
        sql_cursor = self.execute(cmd)
        rows = sql_cursor.fetchone()
        sql_cursor.close()

        return rows != None

    def create_netstat_table(self, table, columns):
        cmd = "create table if not exists %s (test_id int, local boolean" % table
        for column in columns:
            cmd += ", %s bigint" % column
        cmd += (", primary key(test_id, local),"
            "foreign key(test_id) references %s(id) on delete cascade" % self.test_table)
        cmd += ")"
        sql_cursor = self.execute(cmd)
        self.commit()
        sql_cursor.close()

    def alter_netstat_add_column(self, table, column):
        cmd = "alter table %s add column %s bigint" % (table, column)
        sql_cursor = self.execute(cmd)
        self.commit()
        sql_cursor.close()

    def alter_netstat_add_columns(self, table, columns):
        if not columns:
            return
        cmd = "alter table %s" % table
        for i, column in enumerate(columns):
            if i:
                cmd += ", "
            else:
                cmd += " "
            cmd += "add column %s bigint" % column
        sql_cursor = self.execute(cmd)
        self.commit()
        sql_cursor.close()

    def insert_into_netstat(self, table, test_id, local, entries):
        assert(entries)

        cmd = "insert ignore into %s (test_id, local" % table
        for entry in entries:
            cmd += ", %s" % entry.name
        cmd += ") values (%d, %d" % (test_id, local)
        for entry in entries:
            cmd += ", %d" % entry.value
        cmd += ")"
        sql_cursor = self.execute(cmd)
        self.commit()
        sql_cursor.close()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clean", type=str, choices=["zero", "dup"], required=False)
    args = ap.parse_args()

    if args.clean == None:
        return

if __name__ == "__main__":
    sys.exit(main())
