export const lazyLog = (value) => Object.defineProperty(value, "toJSON", { value: () => ({ ...value }) });
