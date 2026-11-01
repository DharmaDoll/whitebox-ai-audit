import { requireSession } from "../../../../lib/session";
import { changeRole } from "../../../../services/members";
export async function PATCH(request: Request, context: { params: Promise<{ id: string }> }) {
  const session = await requireSession(request);
  const { id } = await context.params;
  const body = await request.json();
  if (!["member", "admin"].includes(body.role)) throw new Error("invalid role");
  await changeRole(session, id, body.role);
  return new Response(null, { status: 204 });
}
