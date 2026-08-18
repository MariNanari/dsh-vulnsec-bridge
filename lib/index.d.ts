export declare const inject: string[];
/** DSH subprocess 服务的最小类型面（与 dsh-code-security 同款用法）。 */
interface SubprocessSpawnLike {
    (options: {
        argv: string[];
        cwd?: string;
        stdio?: Record<string, unknown>;
        graceMs?: number;
        signal?: AbortSignal;
    }): {
        done: Promise<{
            exitCode: number | null;
            signal: string | null;
        }>;
        collected: {
            stdout?: {
                readFrom(offset: number): {
                    text: string;
                };
            };
            stderr?: {
                readFrom(offset: number): {
                    text: string;
                };
            };
        };
    };
}
interface PluginContext {
    subprocess: {
        spawn: SubprocessSpawnLike;
    };
    tools: {
        register(definition: Record<string, unknown>, options?: Record<string, unknown>): () => unknown;
    };
    on?: (event: string, listener: () => void) => void;
}
export declare function apply(ctx: PluginContext, config: Record<string, unknown>): void;
export {};
