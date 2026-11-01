import { requireSession } from "../../../../lib/session";
import { cachedSummary } from "../../../../services/cache";
export async function GET(request: Request, context: { params: Promise<{ id: string }> }) {
  return Response.json(await cachedSummary(await requireSession(request), (await context.params).id));
}
