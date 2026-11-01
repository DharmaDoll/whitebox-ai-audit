import { db } from "../lib/db";
import type { ExportJob } from "./queue";
export async function exportInvoice(job: ExportJob) {
  return db.query("SELECT * FROM invoices WHERE id = $1", [job.invoiceId]);
}
