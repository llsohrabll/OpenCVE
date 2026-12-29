"""Check DAG loading and read-only connections without triggering a sync or email."""
import sys
import time
from importlib.metadata import version

from airflow.dag_processing.dagbag import DagBag
from airflow.providers.postgres.hooks.postgres import PostgresHook
from airflow.providers.redis.hooks.redis import RedisHook

expected = {"opencve", "sync_weaknesses", "clean_reports", "summarize_reports", "check_smtp"}
if version("apache-airflow-core") != "3.4.1":
    raise SystemExit("Rebuild the scheduler image for Airflow 3.4.1")
# A standalone check runs outside the DAG processor's bundle import context.
sys.path.insert(0, "/opt/airflow/dags")
loaded = DagBag(dag_folder="/opt/airflow/dags")
missing = expected.difference(loaded.dag_ids)
if loaded.import_errors or missing:
    raise SystemExit(f"Review DAG imports {list(loaded.import_errors)}. Missing workflows {sorted(missing)}")
db = PostgresHook(postgres_conn_id="opencve_postgres")
if db.get_first("SELECT to_regclass('opencve_cves') IS NOT NULL")[0] is not True:
    raise SystemExit("OpenCVE database schema missing")
cache = RedisHook(redis_conn_id="opencve_redis").get_conn()
if not cache.ping() or int(cache.connection_pool.connection_kwargs.get("db", 0)) != 3:
    raise SystemExit("Redis project database unavailable")
# A local import can succeed even when a separate DAG processor is down.
for attempt in range(31):
    registered = {row[0] for row in db.get_records("SELECT dag_id FROM dag WHERE NOT is_stale")}
    if expected <= registered:
        break
    if attempt == 30:
        raise SystemExit(f"Check airflow-dag-processor. Missing workflows {sorted(expected - registered)}")
    time.sleep(2)
print("Airflow 3.4.1 registered five workflows. PostgreSQL and Redis checks passed.")
