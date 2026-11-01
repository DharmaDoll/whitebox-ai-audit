import { db } from "../lib/db";
import { requireAdmin, type Session } from "../lib/session";
export async function changeRole(session: Session, id: string, role: string) {
  requireAdmin(session);
  return db.query("UPDATE memberships SET role = $1 WHERE tenant_id = $2 AND user_id = $3", [role, session.tenantId, id]);
}
