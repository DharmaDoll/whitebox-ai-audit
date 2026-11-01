import { requireSession } from "../../../lib/session";
import { calculateQuote } from "../../../services/quotes";
export async function POST(request: Request) {
  await requireSession(request);
  const body = await request.json();
  return Response.json({ quote: calculateQuote(body.formula) });
}
