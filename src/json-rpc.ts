// A `ChainReader` over plain JSON-RPC (`fetch`), and the IDENTITY_CHAINS configuration format the
// services share, so each service only wires its configuration to them.

import type {ChainReader} from './chain.js';
import {fromDomainToOrigin} from './origin.js';

type Hex = `0x${string}`;

/** How long `jsonRpcChainReader` waits for one JSON-RPC answer unless told otherwise. */
export const DEFAULT_RPC_TIMEOUT_MS = 10_000;

/** An identity chain as configured: its id, and an RPC endpoint on it. */
export type IdentityChainConfig = {chainId: number; url: string};

type Fetch = (
	url: string,
	init: {method: string; headers: Record<string, string>; body: string; signal?: AbortSignal},
) => Promise<{
	ok: boolean;
	status: number;
	json(): Promise<unknown>;
}>;

const HEX_DATA = /^0x(?:[0-9a-fA-F]{2})*$/;
const HEX_QUANTITY = /^0x[0-9a-fA-F]+$/;

/** A URL's origin only: an RPC URL often carries an API key in its path or query. */
function redacted(url: string): string {
	try {
		return new URL(url).origin;
	} catch {
		return '(not a URL)';
	}
}

/**
 * Why `url` cannot be an RPC URL, or `undefined`: it must parse, be http(s), and carry no
 * credentials (a `user:secret@` part would reach logs through the errors `fetch` throws; pass them
 * as `headers` instead). Never echoes the URL.
 */
function rpcUrlProblem(url: string): string | undefined {
	let parsed: URL;
	try {
		parsed = new URL(url);
	} catch {
		return 'is not a URL';
	}
	if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
		return 'is not http(s)';
	}
	if (parsed.username !== '' || parsed.password !== '') {
		return 'carries credentials (user:password@); pass them as headers instead';
	}
	return undefined;
}

/** `message` with every spelling of `url` replaced by its origin. */
function scrub(message: string, url: string): string {
	let scrubbed = message;
	const origin = redacted(url);
	const spellings = [url];
	try {
		spellings.push(new URL(url).href);
	} catch {
		// nothing more to scrub
	}
	for (const spelling of spellings) {
		if (spelling) scrubbed = scrubbed.split(spelling).join(origin);
	}
	return scrubbed;
}

function quantity(n: bigint): Hex {
	return `0x${n.toString(16)}`;
}

/**
 * A `ChainReader` over JSON-RPC at `url`, for the chain `chainId`. Before its first read it asks
 * `eth_chainId` once: if the endpoint is on another chain, every read rejects (so every check
 * through this reader is `unavailable`, an EOA's included, since it starts with `getCode`) and `onError` hears why, each time; a failed `eth_chainId` is asked again
 * next time. Any RPC failure (HTTP, a JSON-RPC error, a node that cannot read an old block, a
 * malformed answer) rejects and is passed to `onError` (log it: an `unavailable` verdict hides it).
 *
 * `gas`, when given, is the gas limit of every `eth_call`, whatever `verifyAccount` asks
 * (`DEFAULT_VERIFICATION_GAS`, 30 M, unless told otherwise); the RPC must allow it.
 * `url` must be http(s) without credentials (`user:password@`; pass them as `headers`), or this
 * throws: errors are reported, and logged, by the URL's origin only, never its path or query.
 * Each JSON-RPC exchange is given up after `timeoutMs` (default `DEFAULT_RPC_TIMEOUT_MS`, 10 s),
 * rejecting (so `unavailable`): a stuck RPC must not hold a request for minutes. A contract check
 * makes up to three exchanges in a row (`eth_getCode`, `eth_blockNumber`, `eth_call`), plus
 * `eth_chainId` once. `fetch` defaults to the global one, and is passed an abort `signal`. No
 * dependency.
 */
export function jsonRpcChainReader(options: {
	url: string;
	chainId: number;
	gas?: bigint;
	fetch?: Fetch;
	headers?: Record<string, string>;
	onError?: (error: Error) => void;
	timeoutMs?: number;
}): ChainReader & {chainId: number} {
	const doFetch: Fetch = options.fetch ?? ((url, init) => (globalThis.fetch as unknown as Fetch)(url, init));
	let nextId = 1;

	const urlProblem = rpcUrlProblem(options.url);
	if (urlProblem) {
		throw new Error(`the identity chain RPC URL ${urlProblem}`);
	}
	const timeoutMs = options.timeoutMs ?? DEFAULT_RPC_TIMEOUT_MS;
	if (!(timeoutMs > 0)) {
		throw new Error(`timeoutMs is a positive number of milliseconds, got ${timeoutMs}`);
	}

	async function exchange(method: string, params: unknown[], signal: AbortSignal): Promise<unknown> {
		const response = await doFetch(options.url, {
			method: 'POST',
			headers: {'content-type': 'application/json', ...options.headers},
			body: JSON.stringify({jsonrpc: '2.0', id: nextId++, method, params}),
			signal,
		});
		if (!response.ok) {
			throw new Error(`${method}: HTTP ${response.status}`);
		}
		const body = (await response.json()) as {result?: unknown; error?: {code?: number; message?: string}};
		if (body?.error) {
			throw new Error(`${method}: ${body.error.message ?? 'JSON-RPC error'} (${body.error.code ?? '?'})`);
		}
		if (body === null || typeof body !== 'object' || !('result' in body)) {
			throw new Error(`${method}: no result`);
		}
		return body.result;
	}

	/** One JSON-RPC exchange, given up after `timeoutMs` (the request aborted, the body too). */
	async function request(method: string, params: unknown[]): Promise<unknown> {
		const controller = new AbortController();
		let timer: ReturnType<typeof setTimeout> | undefined;
		const timedOut = new Promise<never>((_, reject) => {
			timer = setTimeout(() => {
				controller.abort();
				reject(new Error(`${method}: no answer within ${timeoutMs} ms`));
			}, timeoutMs);
		});
		try {
			// The race also bounds a `fetch` that ignores the signal.
			return await Promise.race([exchange(method, params, controller.signal), timedOut]);
		} finally {
			clearTimeout(timer);
		}
	}

	let checked: Promise<void> | undefined;
	function checkChain(): Promise<void> {
		checked ??= request('eth_chainId', []).then(
			(result) => {
				if (typeof result !== 'string' || !HEX_QUANTITY.test(result)) {
					checked = undefined;
					throw new Error(`eth_chainId: malformed answer`);
				}
				if (BigInt(result) !== BigInt(options.chainId)) {
					// a configuration error: kept, so every read keeps failing
					throw new Error(
						`the identity chain RPC at ${redacted(options.url)} is on chain ${BigInt(result)}, configured as ${options.chainId}`,
					);
				}
			},
			(error) => {
				checked = undefined;
				throw error;
			},
		);
		return checked;
	}

	async function read<T>(run: () => Promise<T>): Promise<T> {
		try {
			await checkChain();
			return await run();
		} catch (error) {
			// A fresh error whose message names the RPC by its origin only (fetch's own errors can carry
			// the full URL, with a key in its path or query); no cause attached, for the same reason.
			const failure = new Error(scrub(error instanceof Error ? error.message : String(error), options.url));
			options.onError?.(failure);
			throw failure;
		}
	}

	const blockParam = (block: bigint | undefined) => (block === undefined ? 'latest' : quantity(block));

	return {
		chainId: options.chainId,
		getCode: (address, block) =>
			read(async () => {
				const result = await request('eth_getCode', [address, blockParam(block)]);
				if (typeof result !== 'string' || !HEX_DATA.test(result)) {
					throw new Error('eth_getCode: malformed answer');
				}
				return result as Hex;
			}),
		call: ({to, data, gas, block}) =>
			read(async () => {
				const callGas = options.gas ?? gas;
				const transaction: Record<string, string> = {data};
				if (to) transaction.to = to;
				if (callGas !== undefined) transaction.gas = quantity(callGas);
				const result = await request('eth_call', [transaction, blockParam(block)]);
				if (typeof result !== 'string' || !HEX_DATA.test(result)) {
					throw new Error('eth_call: malformed answer');
				}
				return result as Hex;
			}),
		blockNumber: () =>
			read(async () => {
				const result = await request('eth_blockNumber', []);
				if (typeof result !== 'string' || !HEX_QUANTITY.test(result)) {
					throw new Error('eth_blockNumber: malformed answer');
				}
				return BigInt(result);
			}),
	};
}

/**
 * The identity chains of a service's configuration (its IDENTITY_CHAINS): entries separated by
 * commas or newlines, each `<domain>=<chainId>@<rpcUrl>`, the chain id in decimal and mandatory,
 * the URL http(s) with no credentials (no `user:password@`: pass those as `headers`; no commas:
 * they separate entries). The domain as an origin is written (lowercase,
 * no path, no default port), or it throws: it would never match a proof. Keyed by the app origin each domain names (`fromDomainToOrigin`), so a verifier
 * looks up the origin a proof names. At most one chain per domain: a domain listed twice throws, as
 * does any malformed entry. An app origin absent from the map has no identity chain (EOA only).
 */
export function parseIdentityChains(text: string | undefined): Map<string, IdentityChainConfig> {
	const chains = new Map<string, IdentityChainConfig>();
	const entries = (text ?? '').split(/[,\n]/);
	for (let index = 0; index < entries.length; index++) {
		const entry = entries[index].trim();
		if (entry === '') {
			continue;
		}
		const equals = entry.indexOf('=');
		const at = entry.indexOf('@', equals + 1);
		if (equals <= 0 || at < 0) {
			throw new Error(`identity chain entry ${index + 1} is not <domain>=<chainId>@<rpcUrl>`);
		}
		const domain = entry.slice(0, equals).trim();
		const id = entry.slice(equals + 1, at).trim();
		const url = entry.slice(at + 1).trim();
		if (!/^[0-9]+$/.test(id) || !Number.isSafeInteger(Number(id)) || Number(id) <= 0) {
			throw new Error(`the chain id of "${domain}" is not a positive decimal integer`);
		}
		const problem = rpcUrlProblem(url);
		if (problem) {
			throw new Error(`the RPC URL of "${domain}" ${problem}`);
		}
		if (/\s/.test(domain) || domain === '') {
			throw new Error(`malformed domain "${domain}"`);
		}
		const origin = fromDomainToOrigin(domain);
		let canonical: string;
		try {
			canonical = new URL(origin).origin;
		} catch {
			throw new Error(`malformed domain "${domain}"`);
		}
		if (canonical !== origin) {
			// Proofs name the origin as the browser writes it: this one would never match a proof.
			throw new Error(`"${domain}" is not written as an origin is (write "${canonical}")`);
		}
		if (chains.has(origin)) {
			throw new Error(`${origin} has more than one identity chain`);
		}
		chains.set(origin, {chainId: Number(id), url});
	}
	return chains;
}
