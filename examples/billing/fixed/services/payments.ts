import { db } from "../lib/db";
import type { Session } from "../lib/session";
export async function markPaid(session: Session, invoiceId: string) {
  return db.query("UPDATE invoices SET status = 'paid' WHERE id = $1 AND tenant_id = $2 AND status = 'open' AND EXISTS (SELECT 1 FROM payments p WHERE p.invoice_id = invoices.id AND p.tenant_id = invoices.tenant_id AND p.settled = true)", [invoiceId, session.tenantId]);
}
