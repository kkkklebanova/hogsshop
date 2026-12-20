# Hogsmeade — REST API (C++17 + PostgreSQL)

## Состав
- `main.cpp` — HTTP API на cpp-httplib, PostgreSQL через libpq, JSON через nlohmann/json.
- `db/01_schema.sql` — схема БД.
- `db/02_seed.sql` — демонстрационные разделы, товары, аккаунты и заказы.
- `db/03_demo_passwords.sql` — миграция паролей демонстрационных аккаунтов для входа через API.
- `openapi.yaml` — описание REST API для Swagger Editor / Swagger UI.
- `tests` — интеграционный smoke-тест.

## Требования
- CMake 3.20+
- C++17 compiler
- PostgreSQL 16+
- libpq
- OpenSSL 3

На macOS с Homebrew:
```bash
brew install postgresql@16 openssl@3
brew services start postgresql@16
```

## База данных
Если база и схема уже созданы, не запускайте повторно `01_schema.sql` и `02_seed.sql`.
Для новой установки:
```bash
createdb hogsmeade
psql -d hogsmeade -f db/01_schema.sql
psql -d hogsmeade -f db/02_seed.sql
psql -d hogsmeade -f db/03_demo_passwords.sql
```
Если база уже существует и начальные данные уже загружены, выполните только:
```bash
psql -d hogsmeade -f db/03_demo_passwords.sql
```

Демо-пароль всех шести учебных аккаунтов: `Hogsmeade123!`.
У пользователя Сидорова email изначально не подтверждён; у Кузнецова аккаунт заблокирован.

## Сборка
Откройте папку проекта в CLion, дождитесь загрузки CMake и соберите target `Hogsmeade`.
Или из терминала:
```bash
cmake -S . -B build
cmake --build build
./build/Hogsmeade
```
Сервер слушает `http://localhost:8080`.

## Авторизация
После `POST /api/v1/auth/login` API возвращает `data.id`. Передавайте его в защищённые запросы как `X-User-Id`.
Выход выполняется через `POST /api/v1/auth/logout`.
Пароли хранятся как PBKDF2-HMAC-SHA256 с индивидуальной случайной солью. Подтверждение email в учебном ТЗ выполняется запросом `POST /api/v1/auth/confirm-email`; письмо не отправляется.

## Проверка
При запущенном сервере:
```bash
./tests/smoke.sh
```
В тесте используется демонстрационный пользователь Иванов; после теста выполняется выход из аккаунта.

## OpenAPI
Загрузите `openapi.yaml` в https://editor.swagger.io/ для просмотра документации.

## Middleware
- `/api/v1/admin...` требует `X-API-Key: hogsmeade-secret` и возвращает 403 при отсутствии/неверном ключе.
- Ограничение частоты — максимум 60 запросов за 60 секунд с одного IP, затем HTTP 429.

> Это учебный проект. Перед реальным развёртыванием нужно вынести секреты в переменные окружения, использовать TLS, полноценные сессии/токены и ограничить доступ к демонстрационным учётным записям.


## Публикация в GitHub
В корне проекта:
```bash
git init
git add .
git commit -m "Implement Hogsmeade REST API"
git branch -M main
git remote add origin https://github.com/<your-login>/<repository>.git
git push -u origin main
```
После исправлений:
```bash
git add .
git commit -m "Add orders, authentication and API tests"
git push
```
