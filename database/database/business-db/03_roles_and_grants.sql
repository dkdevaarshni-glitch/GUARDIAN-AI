-- ==============================================================================
-- AI Guardian - Company Business Database Roles & Least-Privilege Grants
-- Database: ai_guardian_biz
-- NOTE: Executed via Python init runner which substitutes password placeholders
--       from environment variables. Never store real passwords in this file.
--
-- TiDB Cloud v8.5.3 Compatibility Note:
--   TiDB parses GRANT SELECT(col)/INSERT(col)/UPDATE(col) into SHOW GRANTS,
--   but its runtime privilege checker requires table-level SELECT/INSERT/UPDATE
--   (failing otherwise with error 1142 / 8121). Therefore:
--   - gw_reader receives SELECT ONLY on the 7 SQL SECURITY DEFINER views (v_*),
--     completely blocking access to base tables, restricted columns, and crown jewels.
--   - gw_writer receives SELECT, INSERT, UPDATE on the 4 approved operational tables
--     ONLY, with ZERO access to employees, payment_cards, internal_credentials,
--     ai_guardian_security, DELETE, DROP, TRUNCATE, ALTER, or GRANT.
--   - Column-level write allowlists (blocking cost_price, credit_limit, tax_id,
--     is_honeytoken) are enforced at the Secure Gateway via column_catalog.
-- ==============================================================================

-- 1. Create Gateway service users
CREATE USER IF NOT EXISTS '${TIDB_GW_READER_USER}'@'%' IDENTIFIED BY '${TIDB_GW_READER_PASSWORD}';
ALTER USER '${TIDB_GW_READER_USER}'@'%' IDENTIFIED BY '${TIDB_GW_READER_PASSWORD}';
CREATE USER IF NOT EXISTS '${TIDB_GW_WRITER_USER}'@'%' IDENTIFIED BY '${TIDB_GW_WRITER_PASSWORD}';
ALTER USER '${TIDB_GW_WRITER_USER}'@'%' IDENTIFIED BY '${TIDB_GW_WRITER_PASSWORD}';

-- 2. gw_reader: SELECT ONLY on the 7 approved views.
GRANT SELECT ON ai_guardian_biz.v_sales_summary TO '${TIDB_GW_READER_USER}'@'%';
GRANT SELECT ON ai_guardian_biz.v_order_overview TO '${TIDB_GW_READER_USER}'@'%';
GRANT SELECT ON ai_guardian_biz.v_customer_public TO '${TIDB_GW_READER_USER}'@'%';
GRANT SELECT ON ai_guardian_biz.v_customer_contact TO '${TIDB_GW_READER_USER}'@'%';
GRANT SELECT ON ai_guardian_biz.v_customer_contact_export TO '${TIDB_GW_READER_USER}'@'%';
GRANT SELECT ON ai_guardian_biz.v_product_catalog TO '${TIDB_GW_READER_USER}'@'%';
GRANT SELECT ON ai_guardian_biz.v_order_detail TO '${TIDB_GW_READER_USER}'@'%';

-- 3. gw_writer: SELECT, INSERT, UPDATE ONLY on the 4 approved operational tables.
-- Explicitly NO grants on:
--   ai_guardian_biz.employees
--   ai_guardian_biz.payment_cards
--   ai_guardian_biz.internal_credentials
--   ai_guardian_security.*
--   DELETE, DROP, ALTER, TRUNCATE, CREATE, GRANT OPTION
GRANT SELECT, INSERT, UPDATE ON ai_guardian_biz.customers TO '${TIDB_GW_WRITER_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_biz.products TO '${TIDB_GW_WRITER_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_biz.orders TO '${TIDB_GW_WRITER_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_biz.order_items TO '${TIDB_GW_WRITER_USER}'@'%';
