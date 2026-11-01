import { db } from "../lib/db";
import type { ExportJob } from "./queue";
export async function exportInvoice(job: ExportJob) {
  if (!job.tenantId) throw new Error("missing trusted tenant");
  return db.query("SELECT * FROM invoices WHERE id = $1 AND tenant_id = $2", [job.invoiceId, job.tenantId]);
}
