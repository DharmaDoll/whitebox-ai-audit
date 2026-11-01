import { publish } from "../jobs/queue";
import { findInvoice } from "../repositories/invoices";
import type { Session } from "../lib/session";
export async function scheduleExport(session: Session, invoiceId: string) {
  await publish({ invoiceId });
}
