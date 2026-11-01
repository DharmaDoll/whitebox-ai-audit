import { requireSession } from "../../../../lib/session";
import { searchInvoices } from "../../../../repositories/invoices";
export async function GET(request: Request) {
  const session = await requireSession(request);
  const term = new URL(request.url).searchParams.get("q") ?? "";
  return Response.json(await searchInvoices(session.tenantId, term));
}
