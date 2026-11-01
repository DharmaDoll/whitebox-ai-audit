import { requireSession } from "../../../../lib/session";
import { readInvoice, changeInvoice } from "../../../../services/invoices";
export async function GET(request: Request, context: { params: Promise<{ id: string }> }) {
  const session = await requireSession(request);
  const { id } = await context.params;
  return Response.json(await readInvoice(session, id));
}
export async function PATCH(request: Request, context: { params: Promise<{ id: string }> }) {
  const session = await requireSession(request);
  const { id } = await context.params;
  const body = await request.json();
  if (!Number.isSafeInteger(body.amountCents) || body.amountCents < 0) throw new Error("invalid amount");
  return Response.json(await changeInvoice(session, id, body.amountCents));
}
