import { requireSession } from "../../../../lib/session";
import { scheduleExport } from "../../../../services/exports";
export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  const session = await requireSession(request);
  await scheduleExport(session, (await context.params).id);
  return new Response(null, { status: 202 });
}
