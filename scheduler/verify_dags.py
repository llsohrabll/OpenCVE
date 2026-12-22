"""Check DAG loading and read-only connections without triggering a sync or email."""
from airflow.models import DagBag
from airflow.providers.postgres.hooks.postgres import PostgresHook
from airflow.providers.redis.hooks.redis import RedisHook

expected = {"opencve", "sync_weaknesses", "clean_reports", "summarize_reports", "check_smtp"}
loaded = DagBag(dag_folder="/opt/airflow/dags", include_examples=False)
missing = expected.difference(loaded.dag_ids)
if loaded.import_errors or missing:
    raise SystemExit(f"Review DAG imports {list(loaded.import_errors)}. Missing workflows {sorted(missing)}")
db = PostgresHook(postgres_conn_id="opencve_postgres")
if db.get_first("SELECT to_regclass('opencve_cves') IS NOT NULL")[0] is not True:
    raise SystemExit("OpenCVE database schema missing")
cache = RedisHook(redis_conn_id="opencve_redis").get_conn()
if not cache.ping() or int(cache.connection_pool.connection_kwargs.get("db", 0)) != 3:
    raise SystemExit("Redis project database unavailable")
print("Five workflows loaded. PostgreSQL and Redis checks passed.")
