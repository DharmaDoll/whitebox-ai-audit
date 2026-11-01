import { db } from "../lib/db";
import type { Session } from "../lib/session";
export async function readInvoice(session: Session, id: string) {
  return (await db.query("SELECT * FROM invoices WHERE id = $1 AND tenant_id = $2", [id, session.tenantId])).rows[0];
}
export async function changeInvoice(session: Session, id: string, amountCents: number) {
  return db.query("UPDATE invoices SET amount_cents = $1 WHERE id = $2 AND tenant_id = $3", [amountCents, id, session.tenantId]);
}
