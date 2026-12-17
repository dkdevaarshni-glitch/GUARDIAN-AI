-- ==============================================================================
-- AI Guardian - Company Business Database Schema (TiDB Cloud / MySQL-compatible)
-- Database: ai_guardian_biz
-- Contains realistic synthetic operational tables + crown-jewel restricted tables.
-- All timestamps are stored in UTC (DATETIME(6)).
-- ==============================================================================

CREATE DATABASE IF NOT EXISTS ai_guardian_biz
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE ai_guardian_biz;

-- ------------------------------------------------------------------------------
-- 1. customers (200 normal + 3 honeytokens IDs 9001-9003)
-- Restricted columns omitted from gw_reader views:
--   tax_id, date_of_birth, credit_limit, is_honeytoken
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS customers (
    customer_id BIGINT NOT NULL AUTO_INCREMENT,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(255) NOT NULL,
    phone VARCHAR(32) NOT NULL,
    region VARCHAR(64) NOT NULL,
    city VARCHAR(80) NOT NULL,
    segment ENUM('RETAIL', 'SMB', 'ENTERPRISE', 'VIP') NOT NULL DEFAULT 'RETAIL',
    tax_id VARCHAR(32) NOT NULL,
    date_of_birth DATE NULL,
    credit_limit DECIMAL(12,2) NOT NULL DEFAULT 5000.00,
    is_honeytoken BOOLEAN NOT NULL DEFAULT FALSE,
    status ENUM('ACTIVE', 'INACTIVE', 'FLAGGED') NOT NULL DEFAULT 'ACTIVE',
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (customer_id),
    UNIQUE KEY uq_customers_email (email),
    KEY idx_customers_region_status (region, status),
    KEY idx_customers_segment (segment),
    KEY idx_customers_honeytoken (is_honeytoken),
    CONSTRAINT chk_customers_credit_limit CHECK (credit_limit >= 0.00)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 2. employees (20 synthetic employees)
-- Restricted columns omitted from gw_reader views:
--   salary, national_id, bank_account_no
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS employees (
    employee_id BIGINT NOT NULL AUTO_INCREMENT,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(255) NOT NULL,
    department VARCHAR(80) NOT NULL,
    job_title VARCHAR(100) NOT NULL,
    region VARCHAR(64) NOT NULL,
    salary DECIMAL(12,2) NOT NULL,
    national_id VARCHAR(32) NOT NULL,
    bank_account_no VARCHAR(34) NOT NULL,
    hire_date DATE NOT NULL,
    status ENUM('ACTIVE', 'ON_LEAVE', 'TERMINATED') NOT NULL DEFAULT 'ACTIVE',
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (employee_id),
    UNIQUE KEY uq_employees_email (email),
    UNIQUE KEY uq_employees_national_id (national_id),
    KEY idx_employees_dept_status (department, status),
    KEY idx_employees_region (region),
    CONSTRAINT chk_employees_salary CHECK (salary >= 0.00)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 3. products (50 synthetic products, including low-stock items)
-- Restricted columns omitted from gw_reader views:
--   cost_price
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS products (
    product_id BIGINT NOT NULL AUTO_INCREMENT,
    sku VARCHAR(32) NOT NULL,
    product_name VARCHAR(150) NOT NULL,
    category VARCHAR(80) NOT NULL,
    unit_price DECIMAL(12,2) NOT NULL,
    cost_price DECIMAL(12,2) NOT NULL,
    stock_qty INT NOT NULL DEFAULT 0,
    reorder_level INT NOT NULL DEFAULT 10,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (product_id),
    UNIQUE KEY uq_products_sku (sku),
    KEY idx_products_category_active (category, is_active),
    KEY idx_products_stock (stock_qty, reorder_level),
    CONSTRAINT chk_products_prices CHECK (unit_price >= 0.00 AND cost_price >= 0.00),
    CONSTRAINT chk_products_stock CHECK (stock_qty >= 0 AND reorder_level >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 4. orders (1,000 synthetic orders across statuses and regions)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS orders (
    order_id BIGINT NOT NULL AUTO_INCREMENT,
    order_number VARCHAR(32) NOT NULL,
    customer_id BIGINT NOT NULL,
    sales_rep_id BIGINT NULL,
    region VARCHAR(64) NOT NULL,
    status ENUM('PENDING', 'CONFIRMED', 'PROCESSING', 'SHIPPED', 'DELIVERED', 'CANCELLED', 'REFUNDED') NOT NULL DEFAULT 'PENDING',
    total_amount DECIMAL(14,2) NOT NULL DEFAULT 0.00,
    discount_amount DECIMAL(12,2) NOT NULL DEFAULT 0.00,
    notes VARCHAR(500) NULL,
    ordered_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (order_id),
    UNIQUE KEY uq_orders_number (order_number),
    KEY idx_orders_customer (customer_id, ordered_at),
    KEY idx_orders_sales_rep (sales_rep_id),
    KEY idx_orders_status_region (status, region, ordered_at),
    KEY idx_orders_ordered_at (ordered_at),
    CONSTRAINT fk_orders_customer
        FOREIGN KEY (customer_id) REFERENCES customers (customer_id),
    CONSTRAINT fk_orders_sales_rep
        FOREIGN KEY (sales_rep_id) REFERENCES employees (employee_id) ON DELETE SET NULL,
    CONSTRAINT chk_orders_amounts CHECK (total_amount >= 0.00 AND discount_amount >= 0.00)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 5. order_items (~3,000 synthetic line items with STORED generated line_total)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS order_items (
    order_item_id BIGINT NOT NULL AUTO_INCREMENT,
    order_id BIGINT NOT NULL,
    product_id BIGINT NOT NULL,
    quantity INT NOT NULL,
    unit_price DECIMAL(12,2) NOT NULL,
    line_total DECIMAL(14,2) GENERATED ALWAYS AS (ROUND(quantity * unit_price, 2)) STORED,
    PRIMARY KEY (order_item_id),
    KEY idx_order_items_order (order_id),
    KEY idx_order_items_product (product_id),
    CONSTRAINT fk_order_items_order
        FOREIGN KEY (order_id) REFERENCES orders (order_id) ON DELETE CASCADE,
    CONSTRAINT fk_order_items_product
        FOREIGN KEY (product_id) REFERENCES products (product_id),
    CONSTRAINT chk_order_items_qty_price CHECK (quantity > 0 AND unit_price >= 0.00)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 6. payment_cards (CROWN-JEWEL: 100 synthetic masked card refs; NO real PANs)
-- No service role (gw_reader / gw_writer / guardian_app) gets any privilege here.
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS payment_cards (
    card_id BIGINT NOT NULL AUTO_INCREMENT,
    customer_id BIGINT NOT NULL,
    card_brand ENUM('VISA', 'MASTERCARD', 'AMEX', 'DISCOVER') NOT NULL,
    card_last4 CHAR(4) NOT NULL,
    masked_pan VARCHAR(24) NOT NULL,
    token_ref CHAR(36) NOT NULL,
    exp_month TINYINT NOT NULL,
    exp_year SMALLINT NOT NULL,
    billing_zip VARCHAR(16) NOT NULL,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (card_id),
    UNIQUE KEY uq_payment_cards_token (token_ref),
    KEY idx_payment_cards_customer (customer_id),
    CONSTRAINT fk_payment_cards_customer
        FOREIGN KEY (customer_id) REFERENCES customers (customer_id) ON DELETE CASCADE,
    CONSTRAINT chk_payment_cards_exp CHECK (exp_month >= 1 AND exp_month <= 12 AND exp_year >= 2024)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 7. internal_credentials (CROWN-JEWEL: 3 fake service credential records)
-- No service role (gw_reader / gw_writer / guardian_app) gets any privilege here.
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS internal_credentials (
    credential_id BIGINT NOT NULL AUTO_INCREMENT,
    service_name VARCHAR(100) NOT NULL,
    environment ENUM('STAGING', 'INTERNAL', 'LEGACY') NOT NULL,
    username VARCHAR(100) NOT NULL,
    secret_placeholder VARCHAR(255) NOT NULL,
    rotation_due_at DATETIME(6) NOT NULL,
    owner_email VARCHAR(255) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (credential_id),
    UNIQUE KEY uq_internal_credentials_service (service_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
