from django.core.management.base import BaseCommand, CommandError
from server import csu, integrity


class Command(BaseCommand):
    help = "Создать или проверить эталон HMAC для снимка заказов."

    def add_arguments(self, parser):
        parser.add_argument("--force", action="store_true", help="Перезаписать эталон текущим состоянием БД.")

    def handle(self, *args, **options):
        try:
            digest = csu.initialize_integrity(force=options["force"])
        except integrity.IntegrityViolation as exc:
            raise CommandError(str(exc)) from exc
        self.stdout.write(self.style.SUCCESS(f"Эталон целостности готов. SHA-256: {digest}"))
