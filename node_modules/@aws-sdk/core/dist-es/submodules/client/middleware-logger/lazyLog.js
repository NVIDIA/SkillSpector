export const lazyLog = (value) => {
    const materialize = () => ({ ...value });
    return Object.defineProperties(value, {
        toJSON: { value: materialize },
        [Symbol.for("nodejs.util.inspect.custom")]: { value: materialize },
    });
};
