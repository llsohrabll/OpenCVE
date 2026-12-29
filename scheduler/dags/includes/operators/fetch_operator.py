import pathlib

import git
from airflow.sdk.exceptions import AirflowException
from includes.operators import KindOperator


class GitFetchOperator(KindOperator):
    def execute(self, context):
        repo_path = self.get_repo_path()

        if not pathlib.Path.exists(repo_path / ".git"):
            raise AirflowException(f"Repository {repo_path} seems empty or broken")

        # Check if remotes is well configured
        repo = git.Repo(repo_path)
        remotes = repo.remotes
        if not remotes:
            raise AirflowException(f"Repository {repo_path} has no remote")

        # Fetch the last changes
        last_commit = repo.head.commit
        self.log.info(f"Local HEAD is {last_commit}")

        self.log.info(f"Fetching last changes from {repo_path}...")
        tracking_branch = repo.active_branch.tracking_branch()
        repo.remotes.origin.fetch()
        # A packed provider has no working tree files. Move only its branch.
        # Also recognize markers created before the project was renamed.
        packed = any(p.is_file() for p in (repo_path / ".git").glob("*-packed"))
        repo.git.reset("--soft" if packed else "--hard", tracking_branch.name)

        if last_commit == repo.head.commit:
            self.log.info("No change detected")
            return

        self.log.info(f"New HEAD is {repo.head.commit})")
