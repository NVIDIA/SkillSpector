/**
 * Lets one async task run at a time. Waiting tasks run one after another once the lock is released.
 *
 * @internal
 */
export declare class Mutex {
    private held;
    /**
     * True while a task holds the lock.
     */
    get isLocked(): boolean;
    /**
     * Waits until the lock is free, then runs `task` while holding it.
     */
    runExclusive<T>(task: () => Promise<T>): Promise<T>;
}
