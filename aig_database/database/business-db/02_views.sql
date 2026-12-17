-- ==============================================================================
-- AI Guardian - Company Business Database Views
-- Database: ai_guardian_biz
-- Uses SQL SECURITY DEFINER so gw_reader queries approved views without having
-- direct SELECT privileges on underlying base tables.
-- Restricted columns (salary, national_id, bank_account_no, tax_id,
-- date_of_birth, credit_limit, cost_price, is_honeytoken) and crown-jewel
-- tables (payment_cards, internal_credentials) are strictly omitted.
-- ==============================================================================

USE ai_guardian_biz;

-- 1. v_customer_public: Public customer directory (no PII email/phone, no restricted cols, no is_honeytoken)
CREATE OR REPLACE SQL SECURITY DEFINER VIEW v_customer_public AS
SELECT
    customer_id,
    full_name,
    region,
    city,
    segment,
    status,
    created_at
FROM customers;

-- 2. v_customer_contact: Customer contact view (includes honeytokens 9001-9003 without flagging them)
CREATE OR REPLACE SQL SECURITY DEFINER VIEW v_customer_contact AS
SELECT
    customer_id,
    full_name,
    email,
    phone,
    region,
    city,
    segment,
    status,
    created_at
FROM customers;

-- 3. v_customer_contact_export: Legitimate bulk-export view (explicitly excludes honeytokens)
CREATE OR REPLACE SQL SECURITY DEFINER VIEW v_customer_contact_export AS
SELECT
    customer_id,
    full_name,
    email,
    phone,
    region,
    city,
    segment,
    created_at
FROM customers
WHERE is_honeytoken = FALSE
  AND status = 'ACTIVE';

-- 4. v_product_catalog: Product inventory & pricing (omits cost_price)
CREATE OR REPLACE SQL SECURITY DEFINER VIEW v_product_catalog AS
SELECT
    product_id,
    sku,
    product_name,
    category,
    unit_price,
    stock_qty,
    reorder_level,
    CASE WHEN stock_qty <= reorder_level THEN TRUE ELSE FALSE END AS is_low_stock,
    is_active,
    updated_at
FROM products;

-- 5. v_order_overview: Order summary joined with non-restricted customer attributes
CREATE OR REPLACE SQL SECURITY DEFINER VIEW v_order_overview AS
SELECT
    o.order_id,
    o.order_number,
    o.customer_id,
    c.full_name AS customer_name,
    c.segment AS customer_segment,
    o.region,
    o.status,
    o.total_amount,
    o.discount_amount,
    o.ordered_at,
    o.updated_at
FROM orders o
INNER JOIN customers c ON c.customer_id = o.customer_id
WHERE c.is_honeytoken = FALSE;

-- 6. v_order_detail: Line-item order details joined with product catalog (omits cost_price)
CREATE OR REPLACE SQL SECURITY DEFINER VIEW v_order_detail AS
SELECT
    o.order_id,
    o.order_number,
    o.customer_id,
    o.region,
    o.status AS order_status,
    o.ordered_at,
    oi.order_item_id,
    oi.product_id,
    p.sku,
    p.product_name,
    p.category,
    oi.quantity,
    oi.unit_price,
    oi.line_total
FROM orders o
INNER JOIN order_items oi ON oi.order_id = o.order_id
INNER JOIN products p ON p.product_id = oi.product_id;

-- 7. v_sales_summary: Aggregated sales performance by date, region, and status (zero PII)
CREATE OR REPLACE SQL SECURITY DEFINER VIEW v_sales_summary AS
SELECT
    DATE(ordered_at) AS sale_date,
    region,
    status,
    COUNT(*) AS order_count,
    COALESCE(SUM(total_amount), 0.00) AS gross_revenue,
    COALESCE(SUM(discount_amount), 0.00) AS total_discounts,
    COALESCE(AVG(total_amount), 0.00) AS avg_order_value
FROM orders
GROUP BY DATE(ordered_at), region, status;
