# AI Guardian Entity-Relationship Diagrams

## 1. Security State Database (`ai_guardian_security`)

```mermaid
erDiagram
    users ||--o{ refresh_tokens : "owns"
    users ||--o{ agents : "registers"
    users ||--o{ missions : "authorizes"
    users ||--o{ approvals : "decides"
    users ||--o{ alerts : "resolves"
    users ||--o{ policies : "updates"
    users ||--o{ query_templates : "creates"

    agents ||--o{ missions : "assigned_to"
    agents ||--o{ requests : "submits"
    agents ||--o| behavior_baselines : "has_baseline"
    agents ||--o{ alerts : "triggers"

    missions ||--o{ requests : "authorizes"
    query_templates ||--o{ requests : "templated_by"

    requests ||--o{ pipeline_stages : "evaluated_in"
    requests ||--|| decisions : "receives"
    requests ||--o{ ai_advisories : "advised_by"
    requests ||--o| approvals : "requires"
    requests ||--o{ tickets : "issued_ticket"
    requests ||--o{ executions : "executed_as"
    requests ||--o{ alerts : "raises"

    approvals ||--o{ tickets : "authorizes"
    tickets ||--o{ executions : "consumed_by"
    executions ||--o{ alerts : "triggers"

    audit_chain_head ||--o{ audit_log : "serializes"
```

## 2. Company Business Database (`ai_guardian_biz`)

```mermaid
erDiagram
    customers ||--o{ orders : "places"
    customers ||--o{ payment_cards : "holds_crown_jewel"
    employees ||--o{ orders : "manages_sales"
    orders ||--o{ order_items : "contains"
    products ||--o{ order_items : "included_in"
```

### View Mapping on `ai_guardian_biz`
- `v_customer_public` -> `customers` (public columns only, no `tax_id`/`date_of_birth`/`credit_limit`/`is_honeytoken`)
- `v_customer_contact` -> `customers` (adds `email`/`phone`, omits restricted columns & `is_honeytoken`)
- `v_customer_contact_export` -> `customers` (`WHERE is_honeytoken = FALSE AND status = 'ACTIVE'`)
- `v_product_catalog` -> `products` (omits `cost_price`)
- `v_order_overview` -> `orders` JOIN `customers` (omits restricted customer PII)
- `v_order_detail` -> `orders` JOIN `order_items` JOIN `products` (omits `cost_price`)
- `v_sales_summary` -> aggregated `orders` by date, `region`, `status`
