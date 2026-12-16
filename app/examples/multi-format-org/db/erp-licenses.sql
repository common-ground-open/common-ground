-- Synthetic legacy ERP allocation dump (intentionally uses legacy column names)
CREATE TABLE erp_allocations (
  alloc_id VARCHAR(16) PRIMARY KEY,
  emp_ref VARCHAR(16) NOT NULL,
  cc_code VARCHAR(16) NOT NULL,
  seat_tier VARCHAR(24) NOT NULL,
  audit_quarter VARCHAR(12) NOT NULL
);

INSERT INTO erp_allocations (alloc_id, emp_ref, cc_code, seat_tier, audit_quarter) VALUES
  ('AL-901', 'u-101', 'CC-410', 'Pro', '2026-Q4'),
  ('AL-902', 'u-102', 'CC-420', 'Pro', '2026-Q4'),
  ('AL-903', 'u-103', 'CC-430', 'Pro', '2026-Q4'),
  ('AL-904', 'u-104', 'CC-410', 'Pro', '2026-Q4'),
  ('AL-905', 'u-105', 'CC-410', 'Pro', '2026-Q4'),
  ('AL-906', 'u-106', 'CC-420', 'Pro', '2026-Q4');
