export class Mutex {
    held;
    get isLocked() {
        return this.held !== undefined;
    }
    async runExclusive(task) {
        while (this.held) {
            await this.held;
        }
        let release;
        this.held = new Promise((resolve) => {
            release = resolve;
        });
        try {
            return await task();
        }
        finally {
            this.held = undefined;
            release();
        }
    }
}
