"""Compare the stable alert layouts with their approved outputs."""
import json
from difflib import unified_diff

from django.core.management.base import BaseCommand, CommandError

from dashboards.ai import profile


def lines(value):
    return json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True).replace("\\n", "\n").splitlines()


class Command(BaseCommand):
    help = "Show every difference between the stable alert layouts and the approved outputs."

    def add_arguments(self, parser):
        parser.add_argument("--accept", action="store_true",
                            help="Replace the approved outputs. Every organization must review the wording again.")

    def handle(self, *args, **options):
        made = profile.build_outputs()
        approved = json.loads(profile.OUTPUTS.read_text(encoding="utf-8")) if profile.OUTPUTS.exists() else {}
        changed = sorted(k for k in {*made, *approved} if made.get(k) != approved.get(k))
        for name in changed:
            self.stdout.write("\n".join(unified_diff(lines(approved.get(name)), lines(made.get(name)),
                                                     name + " · approved", name + " · now", lineterm="")))
        if options["accept"]:
            profile.OUTPUTS.write_text(json.dumps(made, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
            profile.parts.cache_clear()
            self.stdout.write(f"{len(changed)} examples updated. New profile: {profile.current()}")
        elif changed:
            raise CommandError(f"{len(changed)} examples differ from the approved outputs.")
        else:
            self.stdout.write(f"All {len(made)} entries match. Profile: {profile.current()}")
