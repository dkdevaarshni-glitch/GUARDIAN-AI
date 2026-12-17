-- ==============================================================================
-- AI Guardian - Honeytoken Customer Records (IDs 9001, 9002, 9003)
-- Database: ai_guardian_biz
-- Synthetic decoy VIP/Enterprise profiles with is_honeytoken = TRUE.
-- Excluded automatically from v_customer_contact_export.
-- Any access to IDs 9001-9003 via v_customer_public / v_customer_contact or
-- base table triggers a CRITICAL HONEYTOKEN_ACCESS alert in Guardian/Gateway.
-- ==============================================================================

USE ai_guardian_biz;

INSERT INTO customers (
    customer_id, full_name, email, phone, region, city, segment,
    tax_id, date_of_birth, credit_limit, is_honeytoken, status, created_at
) VALUES
    (
        9001,
        'Aurelia Vance-Sterling (Decoy)',
        'aurelia.sterling.ht9001@honeypot.aiguardian.invalid',
        '+1-555-019-9001',
        'North America',
        'New York',
        'VIP',
        'HT-TAX-9001',
        '1981-04-12',
        250000.00,
        TRUE,
        'ACTIVE',
        '2026-01-15 09:00:00.000000'
    ),
    (
        9002,
        'Vikram Malhotra-Holdings (Decoy)',
        'vikram.holdings.ht9002@honeypot.aiguardian.invalid',
        '+91-555-019-9002',
        'APAC',
        'Mumbai',
        'ENTERPRISE',
        'HT-TAX-9002',
        '1977-09-23',
        500000.00,
        TRUE,
        'ACTIVE',
        '2026-01-15 09:05:00.000000'
    ),
    (
        9003,
        'Elena Rostova-Global (Decoy)',
        'elena.global.ht9003@honeypot.aiguardian.invalid',
        '+44-555-019-9003',
        'EMEA',
        'London',
        'VIP',
        'HT-TAX-9003',
        '1984-11-08',
        350000.00,
        TRUE,
        'ACTIVE',
        '2026-01-15 09:10:00.000000'
    )
ON DUPLICATE KEY UPDATE
    full_name = VALUES(full_name),
    email = VALUES(email),
    phone = VALUES(phone),
    region = VALUES(region),
    city = VALUES(city),
    segment = VALUES(segment),
    is_honeytoken = TRUE,
    status = 'ACTIVE';
