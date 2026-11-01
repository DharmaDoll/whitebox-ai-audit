import { db } from "../lib/db";
import type { Session } from "../lib/session";
export async function markPaid(session: Session, invoiceId: string) {
  return db.query("UPDATE invoices SET status = 'paid' WHERE id = $1 AND tenant_id = $2", [invoiceId, session.tenantId]);
}
