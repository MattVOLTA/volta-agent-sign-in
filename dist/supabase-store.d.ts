import type { AgentStore } from './store.js';
/** The part of a Supabase client the store uses. A `SupabaseClient` from @supabase/supabase-js fits. */
export interface SupabaseLike {
    from(table: string): unknown;
}
export interface SupabaseStoreTables {
    clients: string;
    requests: string;
    connections: string;
}
export declare function supabaseAgentStore(db: SupabaseLike, tables: SupabaseStoreTables, now?: () => Date): AgentStore;
