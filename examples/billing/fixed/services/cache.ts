import { findInvoice } from "../repositories/invoices";
import type { Session } from "../lib/session";
const cache = new Map<string, unknown>();
export async function cachedSummary(session: Session, invoiceId: string) {
  const key = `${session.tenantId}:${invoiceId}`;
  if (cache.has(key)) return cache.get(key);
  const invoice = await findInvoice(session.tenantId, invoiceId);
  cache.set(key, invoice);
  return invoice;
}
