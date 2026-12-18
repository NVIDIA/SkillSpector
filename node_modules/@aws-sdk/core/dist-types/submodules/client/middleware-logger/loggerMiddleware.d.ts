import type { AbsoluteLocation, HandlerExecutionContext, InitializeHandler, InitializeHandlerOptions, MetadataBearer, Pluggable } from "@smithy/types";
type LazyLog = <T extends object>(value: T) => T;
export declare const bindLoggerMiddleware: (lazyLog: LazyLog) => () => <Output extends MetadataBearer = MetadataBearer>(next: InitializeHandler<any, Output>, context: HandlerExecutionContext) => InitializeHandler<any, Output>;
export declare const loggerMiddlewareOptions: InitializeHandlerOptions & AbsoluteLocation;
export declare const bindGetLoggerPlugin: (loggerMiddleware: ReturnType<typeof bindLoggerMiddleware>) => (options: any) => Pluggable<any, any>;
export {};
