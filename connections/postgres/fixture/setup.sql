-- debox disposable PostgreSQL fixture.
-- Run as the superuser against the fixture database (debox). Re-runnable: drops and
-- recreates the fixture schema and roles. The passwords below are throwaway values for
-- the disposable container only; never reuse them elsewhere.

-- Drop what an earlier run left behind. Roles are cluster-wide; their objects are not.
DROP SCHEMA IF EXISTS debox_owner CASCADE;
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['debox_reader', 'debox_minimal', 'debox_read_role', 'debox_owner'] LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('DROP OWNED BY %I CASCADE', r);
      EXECUTE format('DROP ROLE %I', r);
    END IF;
  END LOOP;
END $$;

-- Only the fixture logins may connect (PUBLIC can by default).
DO $$
BEGIN
  EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END $$;

-- Schema owner with a small synthetic banking model.
CREATE ROLE debox_owner LOGIN PASSWORD 'debox_owner_pw';
CREATE SCHEMA debox_owner AUTHORIZATION debox_owner;
SET ROLE debox_owner;

CREATE TABLE debox_owner.customers (
  customer_id   integer       PRIMARY KEY,
  full_name     varchar(200)  NOT NULL,
  country_code  char(2),
  created_at    timestamptz   DEFAULT now() NOT NULL
);
COMMENT ON TABLE debox_owner.customers IS 'Synthetic customers for debox fixtures';
CREATE TABLE debox_owner.accounts (
  account_id    bigint         PRIMARY KEY,
  customer_id   integer        NOT NULL REFERENCES debox_owner.customers,
  currency      char(3)        NOT NULL,
  balance       numeric(18, 2) DEFAULT 0 NOT NULL,
  opened_on     date           NOT NULL
);
CREATE TABLE debox_owner.transactions (
  transaction_id bigint         PRIMARY KEY,
  account_id     bigint         NOT NULL REFERENCES debox_owner.accounts,
  amount         numeric(18, 2) NOT NULL,
  booked_at      timestamp      NOT NULL,
  memo           varchar(200)
);
COMMENT ON COLUMN debox_owner.accounts.balance IS 'Current balance in the account currency';
ALTER TABLE debox_owner.accounts ADD CONSTRAINT accounts_currency_ck
  CHECK (currency = upper(currency));
CREATE INDEX accounts_customer_ix ON debox_owner.accounts (customer_id, opened_on DESC);
CREATE INDEX customers_name_ix ON debox_owner.customers (upper(full_name));

-- Range-partitioned daily balances for catalog and partition fixtures.
CREATE TABLE debox_owner.daily_balances (
  account_id  bigint         NOT NULL,
  as_of       date           NOT NULL,
  balance     numeric(18, 2) NOT NULL,
  CONSTRAINT daily_balances_pk PRIMARY KEY (account_id, as_of)
) PARTITION BY RANGE (as_of);
CREATE TABLE debox_owner.daily_balances_p2024h1 PARTITION OF debox_owner.daily_balances
  FOR VALUES FROM (MINVALUE) TO ('2024-07-01');
CREATE TABLE debox_owner.daily_balances_p2024h2 PARTITION OF debox_owner.daily_balances
  FOR VALUES FROM ('2024-07-01') TO ('2025-01-01');

CREATE SEQUENCE debox_owner.transaction_seq START WITH 1000;
CREATE FUNCTION debox_owner.transactions_bi() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.transaction_id IS NULL THEN
    NEW.transaction_id := nextval('debox_owner.transaction_seq');
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER transactions_bi BEFORE INSERT ON debox_owner.transactions
  FOR EACH ROW EXECUTE FUNCTION debox_owner.transactions_bi();

CREATE VIEW debox_owner.customer_balances AS
  SELECT c.customer_id, c.full_name, sum(a.balance) AS total_balance
  FROM debox_owner.customers c
  JOIN debox_owner.accounts a ON a.customer_id = c.customer_id
  GROUP BY c.customer_id, c.full_name;

-- Stands in for Oracle's BANKING_API package.
CREATE FUNCTION debox_owner.account_count(p_customer_id integer) RETURNS bigint
  LANGUAGE sql STABLE AS
  'SELECT count(*) FROM debox_owner.accounts WHERE customer_id = p_customer_id';
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA debox_owner FROM PUBLIC;

INSERT INTO debox_owner.customers (customer_id, full_name, country_code)
  VALUES (1, 'Nguyễn Văn An', 'VN'), (2, 'Jane Example', 'GB');
-- Round-trip edge cases: NULL, non-ASCII text and both sides of a DST change
-- (Europe/London moves from GMT to BST at 01:00 UTC on 2026-03-29).
INSERT INTO debox_owner.customers VALUES
  (3, 'Zoë Null-Country', NULL, '2026-03-29 02:30:00 Europe/London'),
  (4, 'Trần Thị Bình', 'VN', '2026-03-29 00:30:00 Europe/London');
INSERT INTO debox_owner.accounts VALUES
  (100, 1, 'VND', 2500000, '2024-01-15'),
  (101, 2, 'GBP', 1200.50, '2024-03-01');
INSERT INTO debox_owner.transactions VALUES
  (1, 100, 500000, '2024-02-01 09:30:00', 'Lương tháng 1'),
  (2, 101, -40.25, '2024-03-05 14:00:00', 'Card payment');
INSERT INTO debox_owner.daily_balances VALUES
  (100, '2024-03-31', 2500000),
  (101, '2024-09-30', 1200.50);

RESET ROLE;
ANALYZE debox_owner.customers, debox_owner.accounts, debox_owner.transactions,
  debox_owner.daily_balances;

-- Read role: customers, accounts and the view, plus execute on the function.
-- TRANSACTIONS is deliberately left out so reports show a denied table.
CREATE ROLE debox_read_role;
GRANT USAGE ON SCHEMA debox_owner TO debox_read_role;
GRANT SELECT ON debox_owner.customers, debox_owner.accounts, debox_owner.customer_balances
  TO debox_read_role;
GRANT EXECUTE ON FUNCTION debox_owner.account_count(integer) TO debox_read_role;

-- Scoped read-only login that gets its access through the role.
CREATE ROLE debox_reader LOGIN PASSWORD 'debox_reader_pw' IN ROLE debox_read_role;

-- Login that can only connect.
CREATE ROLE debox_minimal LOGIN PASSWORD 'debox_minimal_pw';

DO $$
BEGIN
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO debox_owner, debox_reader, debox_minimal',
                 current_database());
END $$;
