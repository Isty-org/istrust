from __future__ import annotations




import argparse
from pathlib import Path

from app.services.jwt_keys import generate_private_key_file


def main() -> None:
    parser = argparse.ArgumentParser(description="Генерация RSA-ключа для подписи JWT RS256")
    parser.add_argument("--out", default="./data/keys/jwt_private_key.pem", help="Путь для private key PEM")
    args = parser.parse_args()
    path = Path(args.out)
    if not generate_private_key_file(path):
        parser.exit(2, "Файл уже существует. Ключ сохранён без изменений.\n")
    print(f"JWT private key создан: {path}")


if __name__ == "__main__":
    main()
