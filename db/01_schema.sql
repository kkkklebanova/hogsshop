
CREATE SCHEMA IF NOT EXISTS hogsmeade;

SET search_path TO hogsmeade, public;

-- Справочник статусов заказов
CREATE TABLE IF NOT EXISTS order_statuses (
 code VARCHAR(32) PRIMARY KEY,
  title VARCHAR(100) NOT NULL UNIQUE,
sort_order SMALLINT NOT NULL UNIQUE
);

-- Учётные записи пользователей
CREATE TABLE IF NOT EXISTS accounts (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 email VARCHAR(320) NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
full_name VARCHAR(200) NOT NULL,
 role VARCHAR(16) NOT NULL
CHECK (role IN ('USER', 'OPERATOR', 'ADMIN')),
 email_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
 is_logged_in BOOLEAN NOT NULL DEFAULT FALSE,
is_blocked BOOLEAN NOT NULL DEFAULT FALSE,
created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

CHECK (email = LOWER(email)),
CHECK (LENGTH(TRIM(full_name)) > 0)
);

-- Разделы каталога
CREATE TABLE IF NOT EXISTS sections (
                                        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                                        name VARCHAR(100) NOT NULL UNIQUE,
                                        description VARCHAR(500),
                                        is_active BOOLEAN NOT NULL DEFAULT TRUE,
                                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

                                        CHECK (LENGTH(TRIM(name)) > 0)
);

-- Товары: книги, зелья и ингредиенты
CREATE TABLE IF NOT EXISTS items (
                                     id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                                     section_id UUID NOT NULL REFERENCES sections(id)
                                         ON DELETE RESTRICT,
                                     title VARCHAR(200) NOT NULL,
                                     author_or_maker VARCHAR(200) NOT NULL,
                                     price NUMERIC(10, 2) NOT NULL CHECK (price > 0),
                                     stock_quantity INTEGER NOT NULL DEFAULT 0
                                         CHECK (stock_quantity >= 0),
                                     is_active BOOLEAN NOT NULL DEFAULT TRUE,
                                     created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                                     updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

                                     CHECK (LENGTH(TRIM(title)) > 0),
                                     CHECK (LENGTH(TRIM(author_or_maker)) > 0)
);

-- Заказы покупателей
CREATE TABLE IF NOT EXISTS orders (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
item_id UUID NOT NULL REFERENCES items(id)
                                          ON DELETE RESTRICT,
                                      account_id UUID NOT NULL REFERENCES accounts(id)
                                          ON DELETE RESTRICT,
                                      status_code VARCHAR(32) NOT NULL
                                          REFERENCES order_statuses(code),
                                      quantity INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 10),
                                      discount_percent SMALLINT NOT NULL
                                          CHECK (discount_percent IN (0, 5, 10)),
                                      total_price NUMERIC(10, 2) NOT NULL CHECK (total_price >= 0),
                                      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                                      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Индексы для ускорения поиска
CREATE INDEX IF NOT EXISTS idx_items_section
    ON items(section_id);

CREATE INDEX IF NOT EXISTS idx_orders_account
    ON orders(account_id);

CREATE INDEX IF NOT EXISTS idx_orders_item
    ON orders(item_id);

CREATE INDEX IF NOT EXISTS idx_orders_status
    ON orders(status_code);

-- Автоматическое обновление updated_at
CREATE OR REPLACE FUNCTION update_updated_at()
    RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER accounts_updated_at
    BEFORE UPDATE ON accounts
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE OR REPLACE TRIGGER sections_updated_at
    BEFORE UPDATE ON sections
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE OR REPLACE TRIGGER items_updated_at
    BEFORE UPDATE ON items
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE OR REPLACE TRIGGER orders_updated_at
    BEFORE UPDATE ON orders
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();
