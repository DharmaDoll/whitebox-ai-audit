CREATE TABLE invoices (
  id uuid PRIMARY KEY, tenant_id uuid NOT NULL, customer_name text NOT NULL,
  amount_cents integer NOT NULL CHECK (amount_cents >= 0),
  status text NOT NULL CHECK (status IN ('draft', 'open', 'paid', 'cancelled'))
);
CREATE TABLE memberships (
  user_id uuid NOT NULL, tenant_id uuid NOT NULL,
  role text NOT NULL CHECK (role IN ('member', 'admin')),
  PRIMARY KEY (user_id, tenant_id)
);
CREATE TABLE payments (
  id uuid PRIMARY KEY, invoice_id uuid REFERENCES invoices(id),
  tenant_id uuid NOT NULL, settled boolean NOT NULL DEFAULT false
);
-- No RLS is enabled: application queries must enforce tenant ownership.
