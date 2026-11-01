import { db } from "../lib/db";
import { requireAdmin, type Session } from "../lib/session";
export async function ownInvoice(session: Session, id: string) {
  return db.query("SELECT * FROM invoices WHERE tenant_id = $1 AND id = $2", [session.tenantId, id]);
}
export async function adminMember(session: Session, id: string, role: "member" | "admin") {
  requireAdmin(session);
  return db.query("UPDATE memberships SET role = $1 WHERE tenant_id = $2 AND user_id = $3", [role, session.tenantId, id]);
}
export function fixedCalculation(amount: number) { return amount * 0.1; }
