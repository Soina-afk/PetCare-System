-- ============================================================
-- 宠物寄养与健康护理档案管理系统 (PetCare) - PostgreSQL 建表脚本
-- 适用于 Render PostgreSQL / Neon / Supabase 等云端数据库
-- ============================================================

CREATE TABLE IF NOT EXISTS users (
    user_id       SERIAL PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    password_hash VARCHAR(200) NOT NULL,
    real_name     VARCHAR(50)  NOT NULL,
    role          VARCHAR(20)  NOT NULL DEFAULT 'owner' CHECK (role IN ('owner', 'admin')),
    phone         VARCHAR(20)  NOT NULL,
    address       VARCHAR(120) DEFAULT '校内/市区自送',
    created_at    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS kennel_zones (
    zone_id         SERIAL PRIMARY KEY,
    zone_name       VARCHAR(60)   NOT NULL UNIQUE,
    pet_type        VARCHAR(20)   NOT NULL CHECK (pet_type IN ('猫', '犬', '通用')),
    daily_price     DECIMAL(10,2) NOT NULL CHECK (daily_price >= 0),
    capacity        INTEGER       NOT NULL CHECK (capacity > 0),
    available_slots INTEGER       NOT NULL CHECK (available_slots >= 0 AND available_slots <= capacity),
    facilities      TEXT
);

CREATE TABLE IF NOT EXISTS pets (
    pet_id         SERIAL PRIMARY KEY,
    pet_code       VARCHAR(40)  NOT NULL UNIQUE,
    pet_name       VARCHAR(60)  NOT NULL,
    species        VARCHAR(20)  NOT NULL CHECK (species IN ('猫', '犬', '异宠')),
    breed          VARCHAR(60)  NOT NULL,
    owner_id       INTEGER      NOT NULL REFERENCES users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    age_months     INTEGER      NOT NULL CHECK (age_months >= 0),
    weight_kg      DECIMAL(5,2) NOT NULL CHECK (weight_kg > 0),
    vaccine_status VARCHAR(20)  NOT NULL DEFAULT '已接种' CHECK (vaccine_status IN ('已接种', '待补种', '未接种')),
    checkup_date   DATE         NOT NULL,
    health_notes   TEXT,
    created_at     TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS boarding_orders (
    order_id        SERIAL PRIMARY KEY,
    user_id         INTEGER       NOT NULL REFERENCES users(user_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    pet_id          INTEGER       NOT NULL REFERENCES pets(pet_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    zone_id         INTEGER       NOT NULL REFERENCES kennel_zones(zone_id) ON UPDATE CASCADE ON DELETE RESTRICT,
    checkin_date    DATE          NOT NULL,
    checkout_date   DATE          NOT NULL CHECK (checkout_date >= checkin_date),
    actual_checkout DATE,
    care_package    VARCHAR(30)   NOT NULL DEFAULT '基础寄养' CHECK (care_package IN ('基础寄养', '精致洗护', '医疗陪护')),
    total_fee       DECIMAL(10,2) NOT NULL CHECK (total_fee >= 0),
    order_status    VARCHAR(20)   NOT NULL DEFAULT 'pending' CHECK (order_status IN ('pending', 'boarding', 'completed', 'cancelled')),
    handled_by      INTEGER       REFERENCES users(user_id) ON UPDATE CASCADE ON DELETE SET NULL,
    remark          VARCHAR(200),
    created_at      TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_logs (
    log_id      SERIAL PRIMARY KEY,
    user_id     INTEGER     REFERENCES users(user_id) ON UPDATE CASCADE ON DELETE SET NULL,
    username    VARCHAR(50) NOT NULL,
    real_name   VARCHAR(50) NOT NULL,
    action      VARCHAR(40) NOT NULL,
    target_type VARCHAR(30) NOT NULL,
    detail      TEXT        NOT NULL,
    created_at  TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP
);
