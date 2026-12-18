import { NoOpLogger } from "@smithy/core/client";
export const bindLoggerMiddleware = (lazyLog) => () => (next, context) => async (args) => {
    const { clientName, commandName, logger } = context;
    const callLogger = logger && !(logger instanceof NoOpLogger);
    try {
        const response = await next(args);
        if (callLogger) {
            logger.info?.(lazyLog({
                clientName,
                commandName,
                get input() {
                    const input = (context.dynamoDbDocumentClientOptions?.overrideInputFilterSensitiveLog ??
                        context.inputFilterSensitiveLog)(args.input);
                    Object.defineProperty(this, "input", { enumerable: true, value: input });
                    return input;
                },
                get output() {
                    const { $metadata, ...output } = response.output;
                    const filtered = (context.dynamoDbDocumentClientOptions?.overrideOutputFilterSensitiveLog ??
                        context.outputFilterSensitiveLog)(output);
                    Object.defineProperty(this, "output", { enumerable: true, value: filtered });
                    return filtered;
                },
                metadata: response.output.$metadata,
            }));
        }
        return response;
    }
    catch (error) {
        if (callLogger) {
            const { dynamoDbDocumentClientOptions = {} } = context;
            const inputFilterSensitiveLog = dynamoDbDocumentClientOptions.overrideInputFilterSensitiveLog ?? context.inputFilterSensitiveLog;
            logger.error?.({
                clientName,
                commandName,
                input: inputFilterSensitiveLog(args.input),
                error,
                metadata: error.$metadata,
            });
        }
        throw error;
    }
};
export const loggerMiddlewareOptions = {
    name: "loggerMiddleware",
    tags: ["LOGGER"],
    step: "initialize",
    override: true,
};
export const bindGetLoggerPlugin = (loggerMiddleware) => (options) => ({
    applyToStack: (clientStack) => {
        clientStack.add(loggerMiddleware(), loggerMiddlewareOptions);
    },
});
