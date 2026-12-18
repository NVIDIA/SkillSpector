const toBytes = (chunk, encoder) => {
    if (chunk instanceof Uint8Array) {
        return chunk;
    }
    if (typeof chunk === "string") {
        return encoder.encode(chunk);
    }
    throw new TypeError(`aws-chunked encoding: unsupported stream chunk type ${chunk?.constructor?.name ?? typeof chunk}`);
};
export const getAwsChunkedEncodingStream = (readableStream, options) => {
    const { base64Encoder, bodyLengthChecker, checksumAlgorithmFn, checksumLocationName, streamHasher } = options;
    const checksumRequired = base64Encoder !== undefined &&
        bodyLengthChecker !== undefined &&
        checksumAlgorithmFn !== undefined &&
        checksumLocationName !== undefined &&
        streamHasher !== undefined;
    const hash = checksumRequired ? new checksumAlgorithmFn() : undefined;
    const encoder = new TextEncoder();
    const reader = readableStream.getReader();
    return new ReadableStream({
        async pull(controller) {
            while (true) {
                const { value, done } = await reader.read();
                if (done) {
                    controller.enqueue(encoder.encode(`0\r\n`));
                    if (checksumRequired) {
                        const checksum = base64Encoder(await hash.digest());
                        controller.enqueue(encoder.encode(`${checksumLocationName}:${checksum}\r\n\r\n`));
                    }
                    controller.close();
                    return;
                }
                const bytes = toBytes(value, encoder);
                if (bytes.byteLength === 0) {
                    continue;
                }
                hash?.update(bytes);
                controller.enqueue(encoder.encode(`${bytes.byteLength.toString(16)}\r\n`));
                controller.enqueue(bytes);
                controller.enqueue(encoder.encode("\r\n"));
                return;
            }
        },
        async cancel(reason) {
            await reader.cancel(reason);
        },
    });
};
