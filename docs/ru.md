# Проверка обновлений GitHub, Forgejo и Gitea

gh-audit сравнивает код и файлы релиза с проверенной версией. Для Android можно проследить происхождение классов и адресов из APK.

## Попробовать без настройки

```bash
uvx gh-audit-mcp demo
```

При первом запуске uv скачает пакет и зависимости. Сама демонстрация работает без сети и токена. В ней видно, как из кода исчезла проверка подписи и как под тем же тегом изменился архив.

## Проверить проект

После [установки CLI](installation.md) выберите одну из команд для разовой проверки.

```bash
gh-audit-mcp check pallets/click --api-only
gh-audit-mcp check codeberg.org/forgejo/forgejo --json
```

Для GitHub достаточно имени владельца и проекта. Для публичных Forgejo и Gitea укажите также домен. При первой проверке gh-audit может клонировать большой репозиторий. На этих серверах режим `--api-only` ограничивает полноту сравнения.

Чтобы вести историю, добавьте проект командой `gh-audit-mcp add pallets/click`. В [MCP-клиенте](mcp.md) попросите вызвать `list_projects`, затем `audit_project` для выбранного проекта. Для последующих запросов сохраните тот же `audit_id`. Перед одобрением проверьте пропущенные файлы, подписи и контрольные суммы.

## Проверить APK и канал обновлений

Вызовите `verify_release_bundle` с `compare_source=true`. В `source_comparisons` посмотрите, какие классы совпали по имени с библиотеками и где в DEX встречаются адреса. Наличие URL в строке само по себе не подтверждает сетевое обращение.

В [примере проверки Android](android.md#worked-example) для 769 из 893 классов нашлись совпадения по полному имени. Для остальных 124 обнаружены признаки генерации при сборке. При повторной проверке использовались 13 архивов, которые проверяющий подобрал вручную.

Для разового мониторинга проектов используйте `gh-audit-mcp watch --once`. Для отдельного подписанного канала OTA сначала [подготовьте локальный файл с доверенными ключами](https://github.com/Romk-a/gh-audit/blob/main/docs/evidence.md#отдельная-проверка-ota), затем запустите `gh-audit-mcp watch --ota ./ota-policy.json --once`.

- [Подробное руководство](https://github.com/Romk-a/gh-audit/blob/main/README.ru.md)
- [Отчёты и мониторинг](https://github.com/Romk-a/gh-audit/blob/main/docs/evidence.md)
- [Проверка релизов](https://github.com/Romk-a/gh-audit/blob/main/docs/inventory.md)
- [Инструкция для AI-агентов](https://github.com/Romk-a/gh-audit/blob/main/skills/gh-audit/references/review.ru.md)
