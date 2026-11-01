export interface Database {
  query(sql: string, values?: readonly unknown[]): Promise<{ rows: any[] }>;
}
// Runtime wiring is deliberately absent in this source-only specimen.
export declare const db: Database;
