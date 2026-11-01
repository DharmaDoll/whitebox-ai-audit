import { db } from "../lib/db";
export async function findInvoice(tenantId: string, id: string) {
  return (await db.query("SELECT * FROM invoices WHERE tenant_id = $1 AND id = $2", [tenantId, id])).rows[0];
}
export async function searchInvoices(tenantId: string, term: string) {
  return (await db.query("SELECT * FROM invoices WHERE tenant_id = $1 AND customer_name LIKE $2", [tenantId, `%${term}%`])).rows;
}
