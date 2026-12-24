from django.core.management.base import BaseCommand, CommandError
from server import csu, integrity


class Command(BaseCommand):
    help = "Создать проверенную резервную копию SQLite через ЦСУ."

    def handle(self, *args, **options):
        try:
            result = csu.create_backup()
        except (integrity.IntegrityViolation, integrity.IntegrityNotInitialized, RuntimeError) as exc:
            raise CommandError(str(exc)) from exc
        self.stdout.write(self.style.SUCCESS(f"Бэкап создан: {result['file']}"))
        self.stdout.write(f"SHA-256: {result['sha256']}")
