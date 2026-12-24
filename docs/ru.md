# Проверка обновлений GitHub

gh-audit сохраняет проверенную ревизию, показывает изменения кода и сверяет файлы релиза. Демо работает без токена и сети. Оно показывает удаление проверки подписи и замену архива при неизменном теге.

```bash
git clone https://github.com/Romk-a/gh-audit.git
cd gh-audit
python3 gh_audit.py demo
python3 gh_audit.py check pallets/click --api-only
```

Последняя команда обращается к GitHub и выполняет разовую проверку. Чтобы вести историю, добавьте проект через `./run.sh add pallets/click` и запустите `./run.sh`. Перед подтверждением проверьте охват, пропущенные файлы и изменения. Решение о доверии остаётся за вами.

- [Подробное руководство](https://github.com/Romk-a/gh-audit/blob/main/README.ru.md)
- [Отчёты и мониторинг](https://github.com/Romk-a/gh-audit/blob/main/docs/evidence.md)
- [Проверка релизов](https://github.com/Romk-a/gh-audit/blob/main/docs/inventory.md)
- [Инструкция для AI-агентов](https://github.com/Romk-a/gh-audit/blob/main/skills/gh-audit/references/review.ru.md)
