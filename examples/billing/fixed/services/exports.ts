import { publish } from "../jobs/queue";
import { findInvoice } from "../repositories/invoices";
import type { Session } from "../lib/session";
export async function scheduleExport(session: Session, invoiceId: string) {
  if (!await findInvoice(session.tenantId, invoiceId)) throw new Error("not found");
  await publish({ invoiceId, tenantId: session.tenantId });
}
