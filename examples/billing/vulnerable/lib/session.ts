export type Session = { userId: string; tenantId: string; role: "member" | "admin" };
// Trusted adapter contract: verified session cookie -> server-side identity.
// The sample does not implement authentication; its scope begins after this boundary.
export declare function requireSession(request: Request): Promise<Session>;
export function requireAdmin(session: Session): void {
  if (session.role !== "admin") throw new Error("forbidden");
}
