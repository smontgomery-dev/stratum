"""Executed once by Patroni after initdb, before replicas start streaming."""

from pathlib import Path

import psycopg2

connection = psycopg2.connect(
    host="/var/run/postgresql", user="postgres", dbname="postgres"
)
connection.autocommit = True
with connection.cursor() as cur:
    cur.execute("SET synchronous_commit = local")
    cur.execute(
        "CREATE ROLE stratum LOGIN PASSWORD %s",
        (Path("/run/ha/db-secret").read_text(),),
    )
    cur.execute("CREATE DATABASE stratum OWNER stratum")
    cur.execute("GRANT pg_monitor TO stratum")
connection.close()
