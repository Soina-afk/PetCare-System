-- ============================================================
-- 宠物寄养与健康护理档案管理系统 (PetCare) - MySQL 8.0 建表脚本
-- ============================================================

CREATE DATABASE IF NOT EXISTS petcare DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE petcare;

DROP TABLE IF EXISTS boarding_orders;
DROP TABLE IF EXISTS pets;
DROP TABLE IF EXISTS kennel_zones;
DROP TABLE IF EXISTS users;

-- 1. 用户表 (users)
CREATE TABLE users (
    user_id       INT AUTO_INCREMENT PRIMARY KEY COMMENT '用户主键ID',
    username      VARCHAR(50)  NOT NULL UNIQUE COMMENT '登录账号',
    password_hash VARCHAR(128) NOT NULL COMMENT 'SHA-256密码摘要',
    real_name     VARCHAR(50)  NOT NULL COMMENT '真实姓名',
    role          ENUM('owner', 'admin') NOT NULL DEFAULT 'owner' COMMENT '角色(宠主/管理员)',
    phone         VARCHAR(20)  NOT NULL COMMENT '联系电话',
    address       VARCHAR(120) NULL DEFAULT '校内/市区自送' COMMENT '联系地址',
    created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '注册时间'
) ENGINE=InnoDB COMMENT='系统用户表';

-- 2. 寄养分区与房型表 (kennel_zones)
CREATE TABLE kennel_zones (
    zone_id         INT AUTO_INCREMENT PRIMARY KEY COMMENT '分区主键ID',
    zone_name       VARCHAR(60)   NOT NULL UNIQUE COMMENT '分区/房型名称',
    pet_type        ENUM('猫', '犬', '通用') NOT NULL COMMENT '适用宠物类型',
    daily_price     DECIMAL(10,2) NOT NULL COMMENT '每日寄养单价(元)',
    capacity        INT           NOT NULL COMMENT '总房位数',
    available_slots INT           NOT NULL COMMENT '当前空闲房位数',
    facilities      TEXT          NULL COMMENT '配套设施说明',
    CONSTRAINT chk_zone_price CHECK (daily_price >= 0),
    CONSTRAINT chk_zone_slots CHECK (capacity > 0 AND available_slots >= 0 AND available_slots <= capacity)
) ENGINE=InnoDB COMMENT='寄养分区与房型表';

-- 3. 宠物健康档案表 (pets)
CREATE TABLE pets (
    pet_id         INT AUTO_INCREMENT PRIMARY KEY COMMENT '宠物主键ID',
    pet_code       VARCHAR(40)  NOT NULL UNIQUE COMMENT '宠物档案编号',
    pet_name       VARCHAR(60)  NOT NULL COMMENT '宠物昵称',
    species        ENUM('猫', '犬', '异宠') NOT NULL COMMENT '物种类别',
    breed          VARCHAR(60)  NOT NULL COMMENT '具体品种',
    owner_id       INT          NOT NULL COMMENT '所属主人ID',
    age_months     INT          NOT NULL COMMENT '年龄(月)',
    weight_kg      DECIMAL(5,2) NOT NULL COMMENT '体重(kg)',
    vaccine_status ENUM('已接种', '待补种', '未接种') NOT NULL DEFAULT '已接种' COMMENT '疫苗接种状态',
    checkup_date   DATE         NOT NULL COMMENT '最近体检日期',
    health_notes   TEXT         NULL COMMENT '健康与饮食禁忌备注',
    created_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '建档时间',
    CONSTRAINT chk_pet_age CHECK (age_months >= 0),
    CONSTRAINT chk_pet_weight CHECK (weight_kg > 0),
    CONSTRAINT fk_pet_owner
        FOREIGN KEY (owner_id) REFERENCES users(user_id)
        ON UPDATE CASCADE
        ON DELETE RESTRICT
) ENGINE=InnoDB COMMENT='宠物健康档案表';

-- 4. 寄养预约与护理订单表 (boarding_orders)
CREATE TABLE boarding_orders (
    order_id        INT AUTO_INCREMENT PRIMARY KEY COMMENT '订单主键ID',
    user_id         INT           NOT NULL COMMENT '下单宠主ID',
    pet_id          INT           NOT NULL COMMENT '寄养宠物ID',
    zone_id         INT           NOT NULL COMMENT '寄养分区ID',
    checkin_date    DATE          NOT NULL COMMENT '预计入住日期',
    checkout_date   DATE          NOT NULL COMMENT '预计离店日期',
    actual_checkout DATE          NULL COMMENT '实际离店日期',
    care_package    ENUM('基础寄养', '精致洗护', '医疗陪护') NOT NULL DEFAULT '基础寄养' COMMENT '护理套餐',
    total_fee       DECIMAL(10,2) NOT NULL COMMENT '订单总费用(元)',
    order_status    ENUM('pending', 'boarding', 'completed', 'cancelled') NOT NULL DEFAULT 'pending' COMMENT '订单状态',
    handled_by      INT           NULL COMMENT '经办管理员ID',
    remark          VARCHAR(200)  NULL COMMENT '审批/护理备注',
    created_at      DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '下单时间',
    CONSTRAINT chk_order_dates CHECK (checkout_date >= checkin_date),
    CONSTRAINT chk_order_fee CHECK (total_fee >= 0),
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
) ENGINE=InnoDB COMMENT='寄养预约与护理订单表';
