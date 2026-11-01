import { requireSession } from "../../../../lib/session";
import { markPaid } from "../../../../services/payments";
export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  const session = await requireSession(request);
  const { id } = await context.params;
  await markPaid(session, id);
  return new Response(null, { status: 204 });
}
