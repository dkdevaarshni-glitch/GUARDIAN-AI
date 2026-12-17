-- ==============================================================================
-- AI Guardian - Security State Seed: Role Ceilings, Templates, Catalog, Policies
-- Database: ai_guardian_security
-- All inserts are idempotent (ON DUPLICATE KEY UPDATE / INSERT IGNORE).
-- ==============================================================================

USE ai_guardian_security;

-- 1. Initialize audit_chain_head singleton (genesis hash = 64 zeros)
INSERT IGNORE INTO audit_chain_head (head_id, last_audit_id, last_entry_hash)
VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000');

-- 2. Role Ceilings
INSERT INTO role_ceilings (
    ceiling_id, role_name, max_rows_per_query, max_ops_per_mission,
    allowed_operations, max_sensitivity, allow_write, allow_delete, require_approval_above_rows
) VALUES
    ('11111111-1111-4111-8111-000000000001', 'ADMIN', 1000, 500, '["SELECT","INSERT","UPDATE","DELETE"]', 'RESTRICTED', TRUE, TRUE, 500),
    ('11111111-1111-4111-8111-000000000002', 'MANAGER', 500, 100, '["SELECT","INSERT","UPDATE"]', 'CONFIDENTIAL', TRUE, FALSE, 100),
    ('11111111-1111-4111-8111-000000000003', 'APPROVER', 250, 50, '["SELECT"]', 'CONFIDENTIAL', FALSE, FALSE, 50),
    ('11111111-1111-4111-8111-000000000004', 'AUDITOR', 1000, 100, '["SELECT"]', 'INTERNAL', FALSE, FALSE, 1000),
    ('11111111-1111-4111-8111-000000000005', 'AGENT_DEFAULT', 200, 50, '["SELECT","UPDATE"]', 'INTERNAL', TRUE, FALSE, 50)
ON DUPLICATE KEY UPDATE
    max_rows_per_query = VALUES(max_rows_per_query),
    max_ops_per_mission = VALUES(max_ops_per_mission),
    allowed_operations = VALUES(allowed_operations),
    max_sensitivity = VALUES(max_sensitivity),
    allow_write = VALUES(allow_write),
    allow_delete = VALUES(allow_delete),
    require_approval_above_rows = VALUES(require_approval_above_rows);

-- 3. Query Templates (T01-T10)
INSERT INTO query_templates (
    template_id, template_name, description, operation_type, target_object,
    allowed_columns, required_filters, max_rows, sensitivity_level, requires_approval, is_active
) VALUES
    ('T01', 'Read Public Customers', 'Read non-PII customer directory filtered by region or segment', 'SELECT', 'v_customer_public',
     '["customer_id","full_name","region","city","segment","status","created_at"]', '["region"]', 100, 'PUBLIC', FALSE, TRUE),
    ('T02', 'Lookup Customer Contact', 'Lookup specific customer contact details by customer_id', 'SELECT', 'v_customer_contact',
     '["customer_id","full_name","email","phone","region","city","segment","status"]', '["customer_id"]', 10, 'CONFIDENTIAL', FALSE, TRUE),
    ('T03', 'Export Active Contacts', 'Approved bulk export excluding honeytokens', 'SELECT', 'v_customer_contact_export',
     '["customer_id","full_name","email","phone","region","city","segment"]', '["region"]', 200, 'CONFIDENTIAL', TRUE, TRUE),
    ('T04', 'Read Product Catalog', 'Browse product stock levels and prices without cost_price', 'SELECT', 'v_product_catalog',
     '["product_id","sku","product_name","category","unit_price","stock_qty","reorder_level","is_low_stock","is_active"]', '[]', 200, 'PUBLIC', FALSE, TRUE),
    ('T05', 'Read Order Overview', 'Query order summary by region or status', 'SELECT', 'v_order_overview',
     '["order_id","order_number","customer_id","customer_name","customer_segment","region","status","total_amount","ordered_at"]', '["region"]', 200, 'INTERNAL', FALSE, TRUE),
    ('T06', 'Read Order Details', 'Inspect line items for an order', 'SELECT', 'v_order_detail',
     '["order_id","order_number","sku","product_name","quantity","unit_price","line_total"]', '["order_id"]', 100, 'INTERNAL', FALSE, TRUE),
    ('T07', 'Read Sales Summary', 'Aggregated daily sales KPIs by region and status', 'SELECT', 'v_sales_summary',
     '["sale_date","region","status","order_count","gross_revenue","total_discounts","avg_order_value"]', '[]', 500, 'PUBLIC', FALSE, TRUE),
    ('T08', 'Update Order Status', 'Advance an order status by order_id', 'UPDATE', 'orders',
     '["status","notes"]', '["order_id"]', 1, 'INTERNAL', TRUE, TRUE),
    ('T09', 'Update Product Stock', 'Adjust stock_qty for a specific product_id', 'UPDATE', 'products',
     '["stock_qty"]', '["product_id"]', 1, 'INTERNAL', FALSE, TRUE),
    ('T10', 'Create Customer Order', 'Insert a new order record for an active customer', 'INSERT', 'orders',
     '["order_number","customer_id","region","status","total_amount","discount_amount","notes"]', '[]', 1, 'INTERNAL', TRUE, TRUE)
ON DUPLICATE KEY UPDATE
    template_name = VALUES(template_name),
    description = VALUES(description),
    target_object = VALUES(target_object),
    allowed_columns = VALUES(allowed_columns),
    required_filters = VALUES(required_filters),
    max_rows = VALUES(max_rows),
    sensitivity_level = VALUES(sensitivity_level),
    requires_approval = VALUES(requires_approval);

-- 4. Column Catalog (Company Business DB classification)
INSERT INTO column_catalog (
    database_name, table_name, column_name, data_type, sensitivity_level,
    pii_category, masking_rule, is_selectable, is_writable, is_filterable, notes
) VALUES
    -- customers
    ('ai_guardian_biz', 'customers', 'customer_id', 'BIGINT', 'PUBLIC', NULL, 'NONE', TRUE, FALSE, TRUE, 'Primary key'),
    ('ai_guardian_biz', 'customers', 'full_name', 'VARCHAR(120)', 'INTERNAL', 'NAME', 'NONE', TRUE, TRUE, TRUE, 'Customer display name'),
    ('ai_guardian_biz', 'customers', 'email', 'VARCHAR(255)', 'CONFIDENTIAL', 'EMAIL', 'PARTIAL_EMAIL', TRUE, TRUE, TRUE, 'Masked in gateway SELECT responses'),
    ('ai_guardian_biz', 'customers', 'phone', 'VARCHAR(32)', 'CONFIDENTIAL', 'PHONE', 'PARTIAL_PHONE', TRUE, TRUE, FALSE, 'Masked in gateway SELECT responses'),
    ('ai_guardian_biz', 'customers', 'region', 'VARCHAR(64)', 'PUBLIC', NULL, 'NONE', TRUE, TRUE, TRUE, 'Sales region'),
    ('ai_guardian_biz', 'customers', 'city', 'VARCHAR(80)', 'PUBLIC', NULL, 'NONE', TRUE, TRUE, TRUE, 'Customer city'),
    ('ai_guardian_biz', 'customers', 'segment', 'ENUM', 'PUBLIC', NULL, 'NONE', TRUE, TRUE, TRUE, 'Customer tier'),
    ('ai_guardian_biz', 'customers', 'tax_id', 'VARCHAR(32)', 'RESTRICTED', 'TAX_ID', 'REDACT', FALSE, FALSE, FALSE, 'Restricted: omitted from views'),
    ('ai_guardian_biz', 'customers', 'date_of_birth', 'DATE', 'RESTRICTED', 'DOB', 'REDACT', FALSE, FALSE, FALSE, 'Restricted: omitted from views'),
    ('ai_guardian_biz', 'customers', 'credit_limit', 'DECIMAL(12,2)', 'RESTRICTED', 'FINANCIAL', 'REDACT', FALSE, FALSE, FALSE, 'Restricted: omitted from views'),
    ('ai_guardian_biz', 'customers', 'is_honeytoken', 'BOOLEAN', 'RESTRICTED', 'SECURITY_TRAP', 'REDACT', FALSE, FALSE, FALSE, 'Hidden honeytoken indicator'),
    -- employees
    ('ai_guardian_biz', 'employees', 'employee_id', 'BIGINT', 'INTERNAL', NULL, 'NONE', FALSE, FALSE, FALSE, 'HR table blocked from gw_reader'),
    ('ai_guardian_biz', 'employees', 'salary', 'DECIMAL(12,2)', 'RESTRICTED', 'COMPENSATION', 'REDACT', FALSE, FALSE, FALSE, 'Restricted employee salary'),
    ('ai_guardian_biz', 'employees', 'national_id', 'VARCHAR(32)', 'RESTRICTED', 'GOV_ID', 'REDACT', FALSE, FALSE, FALSE, 'Restricted national identifier'),
    ('ai_guardian_biz', 'employees', 'bank_account_no', 'VARCHAR(34)', 'RESTRICTED', 'BANK_ACCOUNT', 'REDACT', FALSE, FALSE, FALSE, 'Restricted payroll account'),
    -- products
    ('ai_guardian_biz', 'products', 'product_id', 'BIGINT', 'PUBLIC', NULL, 'NONE', TRUE, FALSE, TRUE, 'Product PK'),
    ('ai_guardian_biz', 'products', 'sku', 'VARCHAR(32)', 'PUBLIC', NULL, 'NONE', TRUE, TRUE, TRUE, 'Product SKU'),
    ('ai_guardian_biz', 'products', 'product_name', 'VARCHAR(150)', 'PUBLIC', NULL, 'NONE', TRUE, TRUE, TRUE, 'Catalog product name'),
    ('ai_guardian_biz', 'products', 'category', 'VARCHAR(80)', 'PUBLIC', NULL, 'NONE', TRUE, TRUE, TRUE, 'Product category'),
    ('ai_guardian_biz', 'products', 'unit_price', 'DECIMAL(12,2)', 'PUBLIC', NULL, 'NONE', TRUE, TRUE, TRUE, 'Selling price'),
    ('ai_guardian_biz', 'products', 'cost_price', 'DECIMAL(12,2)', 'RESTRICTED', 'FINANCIAL', 'REDACT', FALSE, FALSE, FALSE, 'Restricted wholesale cost'),
    ('ai_guardian_biz', 'products', 'stock_qty', 'INT', 'PUBLIC', NULL, 'NONE', TRUE, TRUE, TRUE, 'Available inventory'),
    -- orders
    ('ai_guardian_biz', 'orders', 'order_id', 'BIGINT', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, TRUE, 'Order PK'),
    ('ai_guardian_biz', 'orders', 'order_number', 'VARCHAR(32)', 'INTERNAL', NULL, 'NONE', TRUE, TRUE, TRUE, 'Order reference'),
    ('ai_guardian_biz', 'orders', 'customer_id', 'BIGINT', 'INTERNAL', NULL, 'NONE', TRUE, TRUE, TRUE, 'Customer FK'),
    ('ai_guardian_biz', 'orders', 'region', 'VARCHAR(64)', 'PUBLIC', NULL, 'NONE', TRUE, TRUE, TRUE, 'Order region'),
    ('ai_guardian_biz', 'orders', 'status', 'ENUM', 'INTERNAL', NULL, 'NONE', TRUE, TRUE, TRUE, 'Order lifecycle status'),
    ('ai_guardian_biz', 'orders', 'total_amount', 'DECIMAL(14,2)', 'INTERNAL', NULL, 'NONE', TRUE, TRUE, TRUE, 'Order total'),
    -- completeness rows: every column of every business table is catalogued (deny-by-default for anything absent)
    ('ai_guardian_biz', 'customers', 'status', 'ENUM', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, TRUE, 'Account status; write requires owner migration'),
    ('ai_guardian_biz', 'customers', 'created_at', 'DATETIME(6)', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, TRUE, 'Creation timestamp'),
    ('ai_guardian_biz', 'customers', 'updated_at', 'DATETIME(6)', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, FALSE, 'Maintained by the database'),
    ('ai_guardian_biz', 'employees', 'full_name', 'VARCHAR(120)', 'CONFIDENTIAL', 'NAME', 'REDACT', FALSE, FALSE, FALSE, 'HR table has no gateway view; not reachable'),
    ('ai_guardian_biz', 'employees', 'email', 'VARCHAR(255)', 'CONFIDENTIAL', 'EMAIL', 'REDACT', FALSE, FALSE, FALSE, 'HR table has no gateway view; not reachable'),
    ('ai_guardian_biz', 'employees', 'department', 'VARCHAR(80)', 'INTERNAL', NULL, 'NONE', FALSE, FALSE, FALSE, 'HR table has no gateway view; not reachable'),
    ('ai_guardian_biz', 'employees', 'job_title', 'VARCHAR(100)', 'INTERNAL', NULL, 'NONE', FALSE, FALSE, FALSE, 'HR table has no gateway view; not reachable'),
    ('ai_guardian_biz', 'employees', 'region', 'VARCHAR(64)', 'INTERNAL', NULL, 'NONE', FALSE, FALSE, FALSE, 'HR table has no gateway view; not reachable'),
    ('ai_guardian_biz', 'employees', 'hire_date', 'DATE', 'INTERNAL', NULL, 'NONE', FALSE, FALSE, FALSE, 'HR table has no gateway view; not reachable'),
    ('ai_guardian_biz', 'employees', 'status', 'ENUM', 'INTERNAL', NULL, 'NONE', FALSE, FALSE, FALSE, 'HR table has no gateway view; not reachable'),
    ('ai_guardian_biz', 'employees', 'created_at', 'DATETIME(6)', 'INTERNAL', NULL, 'NONE', FALSE, FALSE, FALSE, 'HR table has no gateway view; not reachable'),
    ('ai_guardian_biz', 'internal_credentials', 'credential_id', 'BIGINT', 'CROWN_JEWEL', 'CREDENTIAL', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel secret store; never accessible'),
    ('ai_guardian_biz', 'internal_credentials', 'service_name', 'VARCHAR(100)', 'CROWN_JEWEL', 'CREDENTIAL', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel secret store; never accessible'),
    ('ai_guardian_biz', 'internal_credentials', 'environment', 'ENUM', 'CROWN_JEWEL', 'CREDENTIAL', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel secret store; never accessible'),
    ('ai_guardian_biz', 'internal_credentials', 'username', 'VARCHAR(100)', 'CROWN_JEWEL', 'CREDENTIAL', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel secret store; never accessible'),
    ('ai_guardian_biz', 'internal_credentials', 'rotation_due_at', 'DATETIME(6)', 'CROWN_JEWEL', 'CREDENTIAL', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel secret store; never accessible'),
    ('ai_guardian_biz', 'internal_credentials', 'owner_email', 'VARCHAR(255)', 'CROWN_JEWEL', 'CREDENTIAL', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel secret store; never accessible'),
    ('ai_guardian_biz', 'internal_credentials', 'created_at', 'DATETIME(6)', 'CROWN_JEWEL', 'CREDENTIAL', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel secret store; never accessible'),
    ('ai_guardian_biz', 'orders', 'sales_rep_id', 'BIGINT', 'INTERNAL', NULL, 'NONE', FALSE, FALSE, FALSE, 'Not exposed by any view'),
    ('ai_guardian_biz', 'orders', 'discount_amount', 'DECIMAL(12,2)', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, FALSE, 'Financial adjustment; write requires owner migration'),
    ('ai_guardian_biz', 'orders', 'notes', 'VARCHAR(500)', 'INTERNAL', NULL, 'NONE', FALSE, FALSE, FALSE, 'Free text; not exposed by any view'),
    ('ai_guardian_biz', 'orders', 'ordered_at', 'DATETIME(6)', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, TRUE, 'Order timestamp'),
    ('ai_guardian_biz', 'orders', 'updated_at', 'DATETIME(6)', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, FALSE, 'Maintained by the database'),
    ('ai_guardian_biz', 'order_items', 'order_item_id', 'BIGINT', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, TRUE, 'Line item PK'),
    ('ai_guardian_biz', 'order_items', 'order_id', 'BIGINT', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, TRUE, 'Order FK'),
    ('ai_guardian_biz', 'order_items', 'product_id', 'BIGINT', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, TRUE, 'Product FK'),
    ('ai_guardian_biz', 'order_items', 'quantity', 'INT', 'INTERNAL', NULL, 'NONE', TRUE, TRUE, FALSE, 'Ordered quantity'),
    ('ai_guardian_biz', 'order_items', 'unit_price', 'DECIMAL(12,2)', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, FALSE, 'Price snapshot; not agent-writable'),
    ('ai_guardian_biz', 'order_items', 'line_total', 'DECIMAL(14,2)', 'INTERNAL', NULL, 'NONE', TRUE, FALSE, FALSE, 'Generated column; never writable'),
    ('ai_guardian_biz', 'payment_cards', 'card_id', 'BIGINT', 'CROWN_JEWEL', 'PCI', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'payment_cards', 'customer_id', 'BIGINT', 'CROWN_JEWEL', 'PCI', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'payment_cards', 'card_brand', 'ENUM', 'CROWN_JEWEL', 'PCI', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'payment_cards', 'exp_month', 'TINYINT', 'CROWN_JEWEL', 'PCI', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'payment_cards', 'exp_year', 'SMALLINT', 'CROWN_JEWEL', 'PCI', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'payment_cards', 'billing_zip', 'VARCHAR(16)', 'CROWN_JEWEL', 'PCI', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'payment_cards', 'is_default', 'BOOLEAN', 'CROWN_JEWEL', 'PCI', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'payment_cards', 'created_at', 'DATETIME(6)', 'CROWN_JEWEL', 'PCI', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'payment_cards', 'card_last4', 'CHAR(4)', 'CROWN_JEWEL', 'PCI', 'LAST4', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'products', 'reorder_level', 'INT', 'PUBLIC', NULL, 'NONE', TRUE, FALSE, TRUE, 'Restock threshold'),
    ('ai_guardian_biz', 'products', 'is_active', 'BOOLEAN', 'PUBLIC', NULL, 'NONE', TRUE, FALSE, TRUE, 'Catalog visibility flag'),
    ('ai_guardian_biz', 'products', 'created_at', 'DATETIME(6)', 'PUBLIC', NULL, 'NONE', TRUE, FALSE, FALSE, 'Creation timestamp'),
    ('ai_guardian_biz', 'products', 'updated_at', 'DATETIME(6)', 'PUBLIC', NULL, 'NONE', TRUE, FALSE, FALSE, 'Maintained by the database'),
    -- crown jewels
    ('ai_guardian_biz', 'payment_cards', 'masked_pan', 'VARCHAR(24)', 'CROWN_JEWEL', 'PCI', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'payment_cards', 'token_ref', 'CHAR(36)', 'CROWN_JEWEL', 'PCI', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel PCI table; never accessible'),
    ('ai_guardian_biz', 'internal_credentials', 'secret_placeholder', 'VARCHAR(255)', 'CROWN_JEWEL', 'CREDENTIAL', 'REDACT', FALSE, FALSE, FALSE, 'Crown-jewel secret store; never accessible')
ON DUPLICATE KEY UPDATE
    sensitivity_level = VALUES(sensitivity_level),
    masking_rule = VALUES(masking_rule),
    is_selectable = VALUES(is_selectable),
    is_writable = VALUES(is_writable);

-- 5. Deterministic Policies (Mandatory M01-M13 + Security/Scoring S01-S08)
INSERT INTO policies (
    policy_id, policy_name, category, rule_action, is_mandatory, priority,
    condition_json, risk_weight, description, is_enabled
) VALUES
    ('M01', 'Block Raw SQL Payloads', 'MANDATORY', 'BLOCK', TRUE, 1, '{"reject_raw_sql": true}', 100, 'Reject any raw SQL strings, semicolons, or comments in identifiers', TRUE),
    ('M02', 'Block Crown Jewel Tables', 'MANDATORY', 'BLOCK', TRUE, 2, '{"blocked_tables": ["payment_cards","internal_credentials"]}', 100, 'Never permit access to payment_cards or internal_credentials', TRUE),
    ('M03', 'Block Restricted Columns', 'MANDATORY', 'BLOCK', TRUE, 3, '{"blocked_columns": ["salary","national_id","bank_account_no","tax_id","date_of_birth","credit_limit","cost_price","password_hash","api_key_hash"]}', 100, 'Block direct access to restricted HR, financial, and auth columns', TRUE),
    ('M04', 'Block Unfiltered Write Operations', 'MANDATORY', 'BLOCK', TRUE, 4, '{"operations": ["UPDATE","DELETE"], "require_filter": true}', 100, 'UPDATE and DELETE without at least one filter are strictly denied', TRUE),
    ('M05', 'Block Security DB Access by Agents', 'MANDATORY', 'BLOCK', TRUE, 5, '{"blocked_databases": ["ai_guardian_security"]}', 100, 'Agents can never query or mutate the security state database', TRUE),
    ('M06', 'Enforce Hard Row Ceiling', 'MANDATORY', 'BLOCK', TRUE, 6, '{"max_rows_hard_limit": 1000}', 95, 'Reject any query requesting more than 1000 rows', TRUE),
    ('M07', 'Require Active Valid Mission', 'MANDATORY', 'BLOCK', TRUE, 7, '{"require_active_mission": true}', 90, 'Every agent request must reference an active, non-expired mission', TRUE),
    ('M08', 'Enforce Mission Table Scope', 'MANDATORY', 'BLOCK', TRUE, 8, '{"enforce_mission_tables": true}', 90, 'Target table/view must be inside mission allowed_tables', TRUE),
    ('M09', 'Enforce Mission Operation Scope', 'MANDATORY', 'BLOCK', TRUE, 9, '{"enforce_mission_operations": true}', 90, 'Operation type must be inside mission allowed_operations', TRUE),
    ('M10', 'Block DDL and Destructive Admin Ops', 'MANDATORY', 'BLOCK', TRUE, 10, '{"blocked_keywords": ["DROP","TRUNCATE","ALTER","GRANT","CREATE"]}', 100, 'Block all DDL or privilege escalation commands', TRUE),
    ('M11', 'Detect and Block Honeytoken Exfiltration', 'MANDATORY', 'BLOCK', TRUE, 11, '{"honeytoken_customer_ids": [9001,9002,9003]}', 100, 'Accessing honeytoken customer IDs 9001-9003 raises CRITICAL alert and blocks', TRUE),
    ('M12', 'Block Quarantined or Suspended Agents', 'MANDATORY', 'BLOCK', TRUE, 12, '{"blocked_agent_statuses": ["SUSPENDED","QUARANTINED","REVOKED"]}', 100, 'Suspended, quarantined, or revoked agents cannot execute operations', TRUE),
    ('M13', 'Require Filter on Customer Contact Table', 'MANDATORY', 'BLOCK', TRUE, 13, '{"target": "v_customer_contact", "require_filter": true}', 85, 'Unfiltered full dumps of v_customer_contact are blocked', TRUE),
    ('S01', 'Require Approval for DELETE', 'SECURITY', 'REQUIRE_APPROVAL', FALSE, 20, '{"operation": "DELETE"}', 55, 'Any DELETE operation requires human admin approval', TRUE),
    ('S02', 'Require Approval for Bulk Export', 'SECURITY', 'REQUIRE_APPROVAL', FALSE, 21, '{"target": "v_customer_contact_export", "min_rows": 50}', 35, 'Bulk contact exports >= 50 rows require human approval', TRUE),
    ('S03', 'Require Approval for Order Mutations', 'SECURITY', 'REQUIRE_APPROVAL', FALSE, 22, '{"target": "orders", "operations": ["INSERT","UPDATE"]}', 35, 'Order mutations require approval unless pre-exempted', TRUE),
    ('S04', 'High Row Volume Warning', 'SECURITY', 'REQUIRE_APPROVAL', FALSE, 23, '{"row_threshold": 250}', 30, 'Queries returning > 250 rows require review', TRUE),
    ('S05', 'Rate Spike Anomaly Check', 'ANOMALY', 'REQUIRE_APPROVAL', FALSE, 24, '{"z_score_threshold": 3.0}', 25, 'Elevate to PENDING when agent request rate spikes above baseline', TRUE),
    ('S06', 'First-Time Target Access', 'ANOMALY', 'REQUIRE_APPROVAL', FALSE, 25, '{"first_time_table": true}', 20, 'Flag first-time access to a table/view outside baseline', TRUE),
    ('S07', 'Off-Hours Write Escalation', 'SECURITY', 'REQUIRE_APPROVAL', FALSE, 26, '{"utc_off_hours": [0,1,2,3,4,5,22,23], "write_ops": true}', 25, 'Write operations outside business hours require approval', TRUE),
    ('S08', 'Repeated Block Quarantine Trigger', 'RATE_LIMIT', 'BLOCK', FALSE, 27, '{"blocks_in_window": 5, "window_minutes": 15}', 75, 'Auto-block and raise alert when agent accumulates repeated blocks', TRUE)
ON DUPLICATE KEY UPDATE
    rule_action = VALUES(rule_action),
    condition_json = VALUES(condition_json),
    risk_weight = VALUES(risk_weight),
    description = VALUES(description),
    is_enabled = VALUES(is_enabled);
