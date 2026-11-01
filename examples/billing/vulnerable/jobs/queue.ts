export type ExportJob = { invoiceId: string; tenantId?: string };
export declare function publish(job: ExportJob): Promise<void>;
// Queue writes are restricted to the application service, not arbitrary users.
