// The verdicts `verifyAccount` may reuse instead of reading the chain again. Only the ownership
// half: a request's own signature is checked on every request (`verifyRequest` checks it before
// it looks here).

/**
 * A bounded in-memory cache of chain reads and contract verdicts, for `verifyAccount` and
 * `verifyRequest` (`{cache}`). Make one per process with `createVerificationCache`; it can serve
 * several identity chains. Never caches `unavailable`, nor what needs no chain (`malformed`, an
 * EOA's `ecrecover`).
 */
export type VerificationCache = {
	/** @internal */ readonly entries: Map<string, {value: unknown; expires: number}>;
	/** @internal */ readonly ttl: {code: number; positive: number; negative: number};
	/** @internal */ readonly maxEntries: number;
	/** @internal */ readonly now: () => number;
};

/**
 * The cache's lifetimes are security parameters:
 *
 * - `positiveTtlMs` (default 10 min): how long a contract account's accepted proof is reused. It is
 *   the off-chain revocation latency for contract accounts: ERC-1271 answers against the account's
 *   current state, so after a Safe removes the owners who signed, or an account rotates its key, the
 *   old proof keeps verifying here for up to this long.
 * - `codeTtlMs` (default 5 min): how long whether an address has code is reused. It bounds how late
 *   an account's move to code (a 7702 delegation, a deployment) is noticed, during which its old
 *   ECDSA key is still accepted.
 * - `negativeTtlMs` (default 5 s): how long a refusal is reused, kept short so a newly deployed or
 *   newly approved account is not locked out.
 *
 * Acceptances at an explicit block (`atBlock`, which should be finalized: a reorg could change an
 * unfinalized one) never change, and are kept until evicted; refusals there keep `negativeTtlMs`
 * (one may come from too low a gas limit).
 * `maxEntries` (default 10,000) bounds the cache, least recently used out first.
 */
export function createVerificationCache(options?: {
	codeTtlMs?: number;
	positiveTtlMs?: number;
	negativeTtlMs?: number;
	maxEntries?: number;
	/** the clock, for tests */
	now?: () => number;
}): VerificationCache {
	for (const name of ['codeTtlMs', 'positiveTtlMs', 'negativeTtlMs'] as const) {
		const ttl = options?.[name];
		if (ttl !== undefined && !(typeof ttl === 'number' && ttl >= 0)) {
			throw new Error(`${name} is a number of milliseconds, got ${ttl}`);
		}
	}
	return {
		entries: new Map(),
		ttl: {
			code: options?.codeTtlMs ?? 300_000,
			positive: options?.positiveTtlMs ?? 600_000,
			negative: options?.negativeTtlMs ?? 5_000,
		},
		maxEntries:
			options?.maxEntries === undefined
				? 10_000
				: Number.isSafeInteger(options.maxEntries) && options.maxEntries > 0
					? options.maxEntries
					: invalid(`maxEntries is a positive integer, got ${options.maxEntries}`),
		now: options?.now ?? Date.now,
	};
}

function invalid(message: string): never {
	throw new Error(message);
}

/** The cached value under `key`, refreshed as most recently used, or `undefined`. */
export function cacheGet<T>(cache: VerificationCache, key: string): T | undefined {
	const entry = cache.entries.get(key);
	if (!entry) {
		return undefined;
	}
	cache.entries.delete(key);
	if (entry.expires <= cache.now()) {
		return undefined;
	}
	cache.entries.set(key, entry);
	return entry.value as T;
}

/** Keep `value` under `key` for `ttl` ms (`Infinity`: until evicted), evicting the least recently used. */
export function cacheSet(cache: VerificationCache, key: string, value: unknown, ttl: number): void {
	if (!(ttl > 0)) {
		return;
	}
	cache.entries.delete(key);
	cache.entries.set(key, {value, expires: cache.now() + ttl});
	while (cache.entries.size > cache.maxEntries) {
		cache.entries.delete(cache.entries.keys().next().value as string);
	}
}

const readerIds = new WeakMap<object, number>();
let nextReaderId = 0;

/** What names a chain in the keys: its id when the reader gives one, the reader object otherwise. */
export function chainKey(chain: {chainId?: number}): string {
	if (typeof chain.chainId === 'number') {
		return `chain:${chain.chainId}`;
	}
	let id = readerIds.get(chain);
	if (id === undefined) {
		id = nextReaderId++;
		readerIds.set(chain, id);
	}
	return `reader:${id}`;
}
