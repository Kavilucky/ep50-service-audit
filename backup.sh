#!/usr/bin/env bash
# Резервная копия журнала описи: дамп PostgreSQL (в нём зашифрованные фото) + архив настроек. Правило 3-2-1: 3 копии, 2 носителя, 1 вне сервера.
# Ключ ARCHIVE_KEY_HEX из .env храните отдельно от дампа: без ключа фото из копии не расшифровать. Не удаляйте оригиналы, пока восстановление не проверено.
# Ночной запуск по cron (пример): 30 3 * * * cd /opt/serviceaudit && bash backup.sh >> backup.log 2>&1
set -euo pipefail
cd "$(dirname "$0")"
[ -f .env ] || { echo "нет файла .env рядом со скриптом"; exit 1; }
umask 077
STAMP="$(date -u +%Y%m%d_%H%M%S)"
OUT="${BACKUP_DIR:-./backups}"
mkdir -p -- "$OUT"
STAGE="$(mktemp -d "$OUT/.serviceaudit_${STAMP}.XXXXXX")"
trap 'rm -f -- "$STAGE/db.sql.gz" "$STAGE/config.tar.gz"; rmdir -- "$STAGE" 2>/dev/null || :' EXIT
docker compose exec -T postgres sh -ec 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip > "$STAGE/db.sql.gz"
# Здесь только файлы для повторного развёртывания. Рабочий .env и ключи хранятся отдельно.
tar -czf "$STAGE/config.tar.gz" -- .env.example docker-compose.yml init.sql service_audit_n8n.json
NAME="serviceaudit_${STAMP}_${STAGE##*.}"
mv -- "$STAGE" "$OUT/$NAME"
trap - EXIT
echo "Готово: $OUT/$NAME. Скопируйте комплект на второй носитель и вне сервера, затем проверьте восстановление."
