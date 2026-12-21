-- ============================================================
-- 宠物寄养与健康护理档案管理系统 (PetCare) - SQLite 建表脚本
-- 满足：4张关联表、5个外键关系、多种数据类型、6种完整性约束
-- ============================================================

PRAGMA foreign_keys = ON;

DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS boarding_orders;
DROP TABLE IF EXISTS pets;
DROP TABLE IF EXISTS kennel_zones;
DROP TABLE IF EXISTS users;

-- 1. 用户表 (users)
CREATE TABLE users (
    user_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    password_hash VARCHAR(128) NOT NULL,
    real_name     VARCHAR(50)  NOT NULL,
    role          VARCHAR(20)  NOT NULL DEFAULT 'owner' CHECK (role IN ('owner', 'admin')),
    phone         VARCHAR(20)  NOT NULL,
    address       VARCHAR(120) DEFAULT '校内/市区自送',
    created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 2. 寄养分区与房型表 (kennel_zones)
CREATE TABLE kennel_zones (
    zone_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    zone_name       VARCHAR(60)   NOT NULL UNIQUE,
    pet_type        VARCHAR(20)   NOT NULL CHECK (pet_type IN ('猫', '犬', '通用')),
    daily_price     DECIMAL(10,2) NOT NULL CHECK (daily_price >= 0),
    capacity        INTEGER       NOT NULL CHECK (capacity > 0),
    available_slots INTEGER       NOT NULL CHECK (available_slots >= 0 AND available_slots <= capacity),
    facilities      TEXT
);

-- 3. 宠物健康档案表 (pets)
CREATE TABLE pets (
    pet_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    pet_code       VARCHAR(40)  NOT NULL UNIQUE,
    pet_name       VARCHAR(60)  NOT NULL,
    species        VARCHAR(20)  NOT NULL CHECK (species IN ('猫', '犬', '异宠')),
    breed          VARCHAR(60)  NOT NULL,
    owner_id       INTEGER      NOT NULL,
    age_months     INTEGER      NOT NULL CHECK (age_months >= 0),
    weight_kg      DECIMAL(5,2) NOT NULL CHECK (weight_kg > 0),
    vaccine_status VARCHAR(20)  NOT NULL DEFAULT '已接种' CHECK (vaccine_status IN ('已接种', '待补种', '未接种')),
    checkup_date   DATE         NOT NULL,
    health_notes   TEXT,
    created_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_pet_owner
        FOREIGN KEY (owner_id) REFERENCES users(user_id)
        ON UPDATE CASCADE
        ON DELETE RESTRICT
);

-- 4. 寄养预约与护理订单表 (boarding_orders)
CREATE TABLE boarding_orders (
    order_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER       NOT NULL,
    pet_id          INTEGER       NOT NULL,
    zone_id         INTEGER       NOT NULL,
    checkin_date    DATE          NOT NULL,
    checkout_date   DATE          NOT NULL CHECK (checkout_date >= checkin_date),
    actual_checkout DATE,
    care_package    VARCHAR(30)   NOT NULL DEFAULT '基础寄养' CHECK (care_package IN ('基础寄养', '精致洗护', '医疗陪护')),
    total_fee       DECIMAL(10,2) NOT NULL CHECK (total_fee >= 0),
    order_status    VARCHAR(20)   NOT NULL DEFAULT 'pending' CHECK (order_status IN ('pending', 'boarding', 'completed', 'cancelled')),
    handled_by      INTEGER,
    remark          VARCHAR(200),
    created_at      DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_order_user
        FOREIGN KEY (user_id) REFERENCES users(user_id)
        ON UPDATE CASCADE
        ON DELETE RESTRICT,
    CONSTRAINT fk_order_pet
        FOREIGN KEY (pet_id) REFERENCES pets(pet_id)
        ON UPDATE CASCADE
        ON DELETE RESTRICT,
    CONSTRAINT fk_order_zone
        FOREIGN KEY (zone_id) REFERENCES kennel_zones(zone_id)
        ON UPDATE CASCADE
        ON DELETE RESTRICT,
    CONSTRAINT fk_order_handler
        FOREIGN KEY (handled_by) REFERENCES users(user_id)
        ON UPDATE CASCADE
        ON DELETE SET NULL
);

-- 5. 操作审计日志表 (audit_logs)
CREATE TABLE audit_logs (
    log_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER,
    username    VARCHAR(50) NOT NULL,
    real_name   VARCHAR(50) NOT NULL,
    action      VARCHAR(40) NOT NULL,
    target_type VARCHAR(30) NOT NULL,
    detail      TEXT        NOT NULL,
    created_at  DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_log_user
        FOREIGN KEY (user_id) REFERENCES users(user_id)
        ON UPDATE CASCADE
        ON DELETE SET NULL
);
