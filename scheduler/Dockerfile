FROM apache/airflow:slim-3.4.1-python3.12@sha256:905da62be50f8121ff4ee61efd567bf196ac575dd86f5fce487fdb53ef06f4f8
ENV OPENCVE_VERSION=v3.1.0
USER root
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o airflow -g root /home/airflow/repositories
COPY --chown=airflow:root requirements.lock /tmp/requirements.lock
USER airflow
RUN python -m pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements.lock \
    && python -m pip check \
    && python -c "import aiohttp, aiosmtplib, git, openai, psycopg; from importlib.metadata import version; assert version('apache-airflow-core') == '3.4.1'"
COPY --chown=airflow:root airflow.cfg /opt/airflow/airflow.cfg
COPY --chown=airflow:root seed.py verify_dags.py initialize.py /opt/airflow/
COPY --chown=airflow:root dags/ /opt/airflow/dags/
