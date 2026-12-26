FROM apache/airflow:slim-2.10.4-python3.12@sha256:696ce48a24c05033f597b8df7a41cad82cdf2d6576809022a3d0734eb8d1f3b9
ENV OPENCVE_VERSION=v3.1.0
USER root
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o airflow -g root /home/airflow/repositories
COPY --chown=airflow:root requirements.lock /tmp/requirements.lock
USER airflow
RUN python -m pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements.lock \
    && python -m pip check \
    && cp /home/airflow/.local/lib/python3.12/site-packages/airflow/config_templates/default_webserver_config.py /opt/airflow/webserver_config.py && test -s /opt/airflow/webserver_config.py
COPY --chown=airflow:root airflow.cfg /opt/airflow/airflow.cfg
COPY --chown=airflow:root seed.py verify_dags.py /opt/airflow/
COPY --chown=airflow:root dags/ /opt/airflow/dags/
