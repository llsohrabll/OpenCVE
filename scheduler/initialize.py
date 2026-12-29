"""One-shot setup. Any migration or FAB bootstrap error blocks stack startup."""
import os
import subprocess


def main():
    password = os.environ.pop("AIRFLOW_ADMIN_PASSWORD")
    if not password or any(ch in password for ch in "\r\n"):
        raise SystemExit("An Airflow administrator password is required")
    subprocess.run(["airflow", "db", "migrate"], check=True)
    subprocess.run(["airflow", "db", "check-migrations", "--migration-wait-timeout", "60"], check=True)
    # FAB leaves the existing user and credentials unchanged. Avoid credentials
    # in CLI arguments, logs and exception text, even on a failed migration.
    subprocess.run([
        "airflow", "users", "create", "--username", "airflow", "--role", "Admin",
        "--firstname", "Airflow", "--lastname", "Admin", "--email", "airflowadmin@example.com",
    ], input=f"{password}\n{password}\n", text=True, check=True)


if __name__ == "__main__":
    main()
