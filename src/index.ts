// An account's identity across services. A wallet authorizes a KEY SET for an
// app's origin once (the ownership proof: an EIP-191 signature over the
// publication message naming an Ed25519 signing key and an X25519 encryption
// key), and the signing key then signs each request (the request signature:
// Ed25519 over an envelope naming the server, the route, the time and the
// body). A service checks both and so learns, without a wallet prompt per
// request, which account a request speaks for.
//
// Every service that checks this pair (missiv, push-notification-server, the
// trigger service) uses this one implementation, and every app signs with it.

import {keccak_256} from '@noble/hashes/sha3';
import {bytesToHex, hexToBytes} from '@noble/hashes/utils';
import {Signature} from '@noble/secp256k1';
import {DEFAULT_VERIFICATION_GAS, isValidContractSignature, unwrapErc6492, type ChainReader} from './chain.js';
import {cacheGet, cacheSet, chainKey, type VerificationCache} from './cache.js';
import {ed25519PublicKey, ed25519Sign, ed25519Verify, hkdfSha256, sha256, x25519PublicKey} from './crypto.js';

export {DEFAULT_VERIFICATION_GAS, type ChainReader} from './chain.js';
export {createVerificationCache, type VerificationCache} from './cache.js';
export {DEFAULT_RPC_TIMEOUT_MS, jsonRpcChainReader, parseIdentityChains, type IdentityChainConfig} from './json-rpc.js';
export {fromDomainToOrigin} from './origin.js';

export type Address = `0x${string}`;
/** A 32-byte key, as 0x-prefixed lowercase hex. */
export type Key = `0x${string}`;
type PrivateKey = Uint8Array | `0x${string}`;

/** A public key and its private key. */
export type KeyPair = {publicKey: Key; privateKey: Key};

/** An account's keys in an app: an Ed25519 key that signs for it, an X25519 key others encrypt to. */
export type KeySet = {signing: KeyPair; encryption: KeyPair};

/** The public half of a key set, as a publication names it (a `KeySet` is one too). */
export type PublicKeySet = {signing: {publicKey: Key}; encryption: {publicKey: Key}};

/** The HTTP header carrying the request signature: `<timestamp ms>:<Ed25519 public key hex>:<signature hex>`. */
export const REQUEST_SIGNATURE_HEADER = 'SIGNATURE';

/** How far a request's timestamp may be from the server's clock, either way. */
export const DEFAULT_MAX_REQUEST_AGE_MS = 60_000;

const SIGNING_KEY_LABEL = 'delegated-identity ed25519 signing key';
const ENCRYPTION_KEY_LABEL = 'delegated-identity x25519 encryption key';

function toHex(bytes: Uint8Array): Key {
	return `0x${bytesToHex(bytes)}`;
}

/**
 * The key set of an account in an app, from its origin entropy: 32 secret
 * bytes the app holds for the account in this app origin (with
 * `@etherplay/connect`, the origin entropy `deriveOriginKeys` derives per app
 * origin, never the origin signer's private key, whose public key is public).
 * An Ed25519 key and an X25519 key, each HKDF-SHA256 of the origin entropy
 * (empty salt) under its own label, never one converted from the other.
 * Deterministic, so every device of the account derives the same set. Any 32
 * bytes are accepted; throws on any other length.
 */
export function deriveKeySet(originEntropy: Uint8Array | `0x${string}`): KeySet {
	const ikm = toPrivateKeyBytes(originEntropy);
	if (ikm.length !== 32) {
		throw new Error(`the origin entropy is 32 bytes, got ${ikm.length}`);
	}
	const signing = hkdfSha256(ikm, SIGNING_KEY_LABEL, 32);
	const encryption = hkdfSha256(ikm, ENCRYPTION_KEY_LABEL, 32);
	return {
		signing: {publicKey: toHex(ed25519PublicKey(signing)), privateKey: toHex(signing)},
		encryption: {publicKey: toHex(x25519PublicKey(encryption)), privateKey: toHex(encryption)},
	};
}

const KEY_PATTERN = /^0x[0-9a-fA-F]{64}$/;

/** The two keys of a publication, algorithm-tagged, lowercase. Throws on a key that is not 32 bytes of hex. */
function taggedKeys(keySet: PublicKeySet): {signing: string; encryption: string} {
	const signing = keySet?.signing?.publicKey;
	const encryption = keySet?.encryption?.publicKey;
	if (typeof signing !== 'string' || !KEY_PATTERN.test(signing)) {
		throw new Error('the signing key is not 32 bytes of 0x-prefixed hex');
	}
	if (typeof encryption !== 'string' || !KEY_PATTERN.test(encryption)) {
		throw new Error('the encryption key is not 32 bytes of 0x-prefixed hex');
	}
	return {signing: `ed25519:${signing.toLowerCase()}`, encryption: `x25519:${encryption.toLowerCase()}`};
}

/**
 * The message a wallet signs to authorize a key set for an app's origin: the
 * origin, a warning, and each key on its own line, algorithm-tagged, with what
 * it is for. A wire contract: wallets sign it and every service checks it.
 * Throws on a malformed key.
 */
export function originPublicKeyPublicationMessage(orig: string, keySet: PublicKeySet): string {
	const keys = taggedKeys(keySet);
	return [
		`Origin: ${orig}`,
		'',
		'IMPORTANT: Only sign on trusted websites.',
		'',
		'This authorizes the following keys for your account:',
		'',
		'Signing key, to act for your account in this app:',
		keys.signing,
		'',
		'Encryption key, for others to send you encrypted messages:',
		keys.encryption,
	].join('\n');
}

const utf8 = new TextEncoder();

/**
 * A key set's reference: SHA-256 of its two tagged keys (`ed25519:0x…`, a
 * newline, `x25519:0x…`), as 0x-prefixed hex. Throws on a malformed key.
 */
export async function keySetRef(keySet: PublicKeySet): Promise<`0x${string}`> {
	const keys = taggedKeys(keySet);
	return toHex(await sha256(utf8.encode(`${keys.signing}\n${keys.encryption}`)));
}

/** EIP-191 (`personal_sign`): keccak256 of "\x19Ethereum Signed Message:\n" + the message's byte length + the message. */
function hashMessage(message: string): Uint8Array {
	const bytes = utf8.encode(message);
	const prefix = utf8.encode(`\x19Ethereum Signed Message:\n${bytes.length}`);
	const prefixed = new Uint8Array(prefix.length + bytes.length);
	prefixed.set(prefix);
	prefixed.set(bytes, prefix.length);
	return keccak_256(prefixed);
}

/**
 * The address (lowercase) that signed `message` with EIP-191, from a 65-byte
 * signature (r, s, v with v 27/28 or 0/1) or a 64-byte EIP-2098 one (the
 * parity in s's top bit). Throws on a malformed signature.
 */
function recoverMessageAddress(message: string, signature: `0x${string}`): Address {
	const bytes = hexToBytes(signature.slice(2));
	let compact: Uint8Array;
	let recovery: number;
	if (bytes.length === 65) {
		const v = bytes[64];
		recovery = v >= 27 ? v - 27 : v;
		compact = bytes.slice(0, 64);
	} else if (bytes.length === 64) {
		recovery = bytes[32] >> 7;
		compact = bytes.slice();
		compact[32] &= 0x7f;
	} else {
		throw new Error(`a signature is 64 or 65 bytes, got ${bytes.length}`);
	}
	if (recovery !== 0 && recovery !== 1) {
		throw new Error(`invalid recovery value`);
	}
	const point = Signature.fromCompact(compact).addRecoveryBit(recovery).recoverPublicKey(hashMessage(message));
	const uncompressed = point.toRawBytes(false);
	return `0x${bytesToHex(keccak_256(uncompressed.slice(1)).slice(12))}`;
}

function toPrivateKeyBytes(privateKey: PrivateKey): Uint8Array {
	return typeof privateKey === 'string' ? hexToBytes(privateKey.slice(2)) : privateKey;
}

/**
 * The account (lowercase) whose wallet signed the ownership proof of this key
 * set for this app origin. A proof for another key set or another origin
 * recovers another account. Throws on a malformed signature or key.
 */
export async function recoverAccount(proof: {
	appOrigin: string;
	keySet: PublicKeySet;
	ownershipSignature: `0x${string}`;
}): Promise<Address> {
	const message = originPublicKeyPublicationMessage(proof.appOrigin, proof.keySet);
	return recoverMessageAddress(message, proof.ownershipSignature);
}

/**
 * Whether a proof made with ECDSA alone (`ecrecover`) is still accepted from an account without
 * code: `'ecdsa-accepted'` now, `'ecdsa-rejected'` once the protocol deactivates ECDSA (the post-
 * quantum transition), when only an account's code can prove it.
 */
export type VerificationPolicy = 'ecdsa-accepted' | 'ecdsa-rejected';

/** How `verifyAccount` and `verifyRequest` check an ownership proof. */
export type VerificationOptions = {
	/**
	 * The app domain's identity chain (one per domain, the verifier's configuration, never a hint
	 * from the request): what lets an account whose authority is code (a Safe, a 4337, 7702,
	 * frame-transaction or post-quantum account) prove itself. Without it, only `ecrecover`.
	 */
	chain?: ChainReader;
	/** Default `'ecdsa-accepted'`. `'ecdsa-rejected'` needs a `chain`. */
	policy?: VerificationPolicy;
	/** The gas limit passed with the `eth_call` (default `DEFAULT_VERIFICATION_GAS`). */
	gas?: bigint;
	/**
	 * Check at this block instead of the latest (the chain's node must still serve its state: an
	 * archive node for old blocks, `unavailable` otherwise). "Was this proof valid at block B?"
	 * Unused without a `chain` (an ECDSA proof is timeless). With a `cache`, an acceptance at B is
	 * kept until evicted: pass a finalized block, which a reorg cannot change.
	 */
	atBlock?: bigint;
	/** Reuse chain reads and contract verdicts (`createVerificationCache`). Unused without a `chain`. */
	cache?: VerificationCache;
};

/**
 * A verdict on an ownership proof.
 *
 * - `ok`: `via: 'ecdsa'` (`ecrecover` yields the address) or `via: 'contract'` (the account's code
 *   accepted it), with the `block` it was checked at when known (`atBlock`, or the reader's
 *   `blockNumber()`).
 * - `not-authorized`: well formed, but not the address's. With a `chain`, `account` says which check
 *   refused (`'eoa'`: no code; `'contract'`: the account's code, which it has at `block`;
 *   `'counterfactual'`: an ERC-6492 claim for an address with no code at `block`, an account not
 *   deployed or a wallet), so a reader can tell "this account's code no longer accepts this key" (only
 *   `'contract'`) from "never this account's". Absent when unknown (the RPC failed on that read).
 * - `malformed`: does not parse (see `verifyAccount`).
 * - `unavailable`: the chain's RPC failed. Never a refusal: a service answers it as unavailable
 *   (503), never as forbidden.
 */
export type VerifiedAccount =
	| {ok: true; via: 'ecdsa'}
	| {ok: true; via: 'contract'; block?: bigint}
	| {ok: false; reason: 'not-authorized'; account?: 'eoa' | 'contract' | 'counterfactual'; block?: bigint}
	| {ok: false; reason: 'malformed' | 'unavailable'};

const ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
const HEX_PATTERN = /^0[xX](?:[0-9a-fA-F]{2})*$/;

/**
 * Does this ownership proof authorize the key set for the app origin on behalf of the CLAIMED
 * `address`? The proof is checked against the claim, never only recovered.
 *
 * Without `chain`, as `recoverAccount` then a comparison: `ecrecover` must yield `address`, so a
 * contract account is `not-authorized`. With `chain`:
 *
 * 1. A signature ending in the ERC-6492 suffix (an account not deployed yet) is unwrapped and the
 *    account's code decides, after its factory call, whatever `getCode` says.
 * 2. Otherwise `getCode(address)`. No code: an EOA, `ecrecover` must yield `address` (refused under
 *    `'ecdsa-rejected'`).
 * 3. Code: the account decides, alone: `isValidSignature(EIP-191 digest of the message, signature)`
 *    must return exactly `0x1626ba7e`. No `ecrecover` fallback, so an account that moved to code
 *    cannot be spoken for by its old key.
 *
 * Every read is at `atBlock` when given. Otherwise `getCode` reads the latest state, and a contract
 * check reads the reader's `blockNumber()` first and runs at that block, reported in the verdict.
 *
 * `malformed`: a key set that is not two 32-byte keys; a signature checked with `ecrecover` that is
 * not 64 or 65 bytes of hex, or not a curve point; one checked by code that is not hex, is an
 * ERC-6492 wrapper that does not decode, or is too long for one `eth_call` to carry (EIP-3860:
 * about 47 KB with its 6492 factory call). Otherwise a signature checked by code is opaque bytes.
 * `not-authorized`: well formed, but not `address`'s (a claimed address that is not 20 bytes of
 * hex is no one's). `unavailable`: the chain's RPC failed.
 *
 * With `cache`, chain reads and contract verdicts are reused within its lifetimes (see
 * `createVerificationCache`), keyed by the chain, the address, the message (app origin and key
 * set), the signature and the block.
 */
export async function verifyAccount(
	proof: {address: string; appOrigin: string; keySet: PublicKeySet; ownershipSignature: `0x${string}`},
	options?: VerificationOptions,
): Promise<VerifiedAccount> {
	const policy = checkedOptions(options);
	const chain = options?.chain;
	let message: string;
	try {
		message = originPublicKeyPublicationMessage(proof.appOrigin, proof.keySet);
	} catch {
		return {ok: false, reason: 'malformed'};
	}
	if (typeof proof.ownershipSignature !== 'string') {
		return {ok: false, reason: 'malformed'};
	}
	const ecdsa = (): VerifiedAccount => {
		let recovered: Address;
		try {
			recovered = recoverMessageAddress(message, proof.ownershipSignature);
		} catch {
			return {ok: false, reason: 'malformed'};
		}
		if (typeof proof.address === 'string' && recovered === proof.address.toLowerCase()) {
			return {ok: true, via: 'ecdsa'};
		}
		return chain ? {ok: false, reason: 'not-authorized', account: 'eoa'} : {ok: false, reason: 'not-authorized'};
	};
	if (!chain) {
		return ecdsa();
	}
	if (typeof proof.address !== 'string' || !ADDRESS_PATTERN.test(proof.address)) {
		return {ok: false, reason: 'not-authorized'};
	}
	const account = proof.address.toLowerCase() as Address;
	if (!HEX_PATTERN.test(proof.ownershipSignature)) {
		return {ok: false, reason: 'malformed'};
	}
	const signature = `0x${proof.ownershipSignature.slice(2).toLowerCase()}` as const;
	const gas = options?.gas ?? DEFAULT_VERIFICATION_GAS;
	const atBlock = options?.atBlock;
	const cache = options?.cache;
	const chainName = cache ? chainKey(chain) : '';
	const blockName = atBlock === undefined ? 'latest' : atBlock.toString();
	const digest = hashMessage(message);

	const contract = async (request: {
		signature: `0x${string}`;
		factory?: Address;
		factoryCalldata?: `0x${string}`;
	}): Promise<VerifiedAccount> => {
		const key = `proof|${chainName}|${blockName}|${account}|${bytesToHex(digest)}|${bytesToHex(keccak_256(signature))}`;
		if (cache) {
			const cached = cacheGet<VerifiedAccount>(cache, key);
			if (cached) {
				return {...cached};
			}
		}
		let block: bigint | undefined = atBlock;
		let valid: boolean | 'too-large';
		try {
			if (block === undefined && chain.blockNumber) {
				block = await chain.blockNumber();
			}
			valid = await isValidContractSignature(chain, {account, hash: digest, ...request}, gas, block);
		} catch {
			return {ok: false, reason: 'unavailable'};
		}
		if (valid === 'too-large') {
			return {ok: false, reason: 'malformed'};
		}
		const verdict: VerifiedAccount = valid
			? {ok: true, via: 'contract', ...(block === undefined ? {} : {block})}
			: {ok: false, reason: 'not-authorized', account: 'contract', ...(block === undefined ? {} : {block})};
		if (cache) {
			// An acceptance at an explicit block stays true; a refusal may be the gas limit's.
			const ttl = valid ? (atBlock !== undefined ? Infinity : cache.ttl.positive) : cache.ttl.negative;
			cacheSet(cache, key, {...verdict}, ttl);
		}
		return verdict;
	};

	/** Whether the address has code at `block` (the latest when undefined), cached; throws when the RPC fails. */
	const hasCodeAt = async (block: bigint | undefined): Promise<boolean> => {
		const codeKey = `code|${chainName}|${block === undefined ? 'latest' : block.toString()}|${account}`;
		const cached = cache ? cacheGet<boolean>(cache, codeKey) : undefined;
		if (cached !== undefined) {
			return cached;
		}
		const code: string | undefined | null = await (block === undefined
			? chain.getCode(account)
			: chain.getCode(account, block));
		const result = !(code === undefined || code === null || code === '' || code === '0x');
		if (cache) {
			cacheSet(cache, codeKey, result, block !== undefined ? Infinity : cache.ttl.code);
		}
		return result;
	};

	let wrapped;
	try {
		wrapped = unwrapErc6492(signature);
	} catch {
		return {ok: false, reason: 'malformed'};
	}
	if (wrapped) {
		const verdict = await contract(wrapped);
		if (verdict.ok || verdict.reason !== 'not-authorized') {
			return verdict;
		}
		// No code was asked first: say 'contract' only if the address has code, so a refusal of an
		// ERC-6492 claim for a wallet (or for nothing deployed) is not read as "its code refused".
		const {account: _, ...refusal} = verdict;
		try {
			return (await hasCodeAt(verdict.block ?? atBlock))
				? {...refusal, account: 'contract'}
				: {...refusal, account: 'counterfactual'};
		} catch {
			return refusal;
		}
	}

	let hasCode: boolean;
	try {
		hasCode = await hasCodeAt(atBlock);
	} catch {
		return {ok: false, reason: 'unavailable'};
	}
	if (!hasCode) {
		return policy === 'ecdsa-rejected' ? {ok: false, reason: 'not-authorized', account: 'eoa'} : ecdsa();
	}
	return contract({signature});
}

/** The policy the options name, or a throw for a configuration that cannot be meant. */
function checkedOptions(options: VerificationOptions | undefined): VerificationPolicy {
	const policy = options?.policy ?? 'ecdsa-accepted';
	if (policy !== 'ecdsa-accepted' && policy !== 'ecdsa-rejected') {
		throw new Error(`unknown verification policy: ${String(policy)}`);
	}
	if (!options?.chain) {
		if (policy === 'ecdsa-rejected') {
			throw new Error("the 'ecdsa-rejected' policy needs a chain: without one, no account could prove itself");
		}
	}
	if (options?.atBlock !== undefined && (typeof options.atBlock !== 'bigint' || options.atBlock < 0n)) {
		throw new Error('atBlock is a block number, as a bigint');
	}
	return policy;
}

/** What a request signature covers: which server, which route, when, and the body. */
export type RequestToSign = {
	/** the origin of the server the request is for, e.g. `https://push.example` */
	serverOrigin: string;
	/** the HTTP method, e.g. `POST` */
	method: string;
	/** the path and query, e.g. `/api/register` */
	path: string;
	/** the raw body, exactly as sent (`''` for none) */
	body: string;
};

/**
 * The envelope a signing key signs (Ed25519 over its UTF-8 bytes): a purpose
 * line, then the server origin, the route, the timestamp and the body's
 * SHA-256. A signature for one server, route or body verifies for no other.
 */
export async function requestMessage(request: RequestToSign & {timestamp: number}): Promise<string> {
	return [
		'delegated-identity ed25519 request v1',
		`origin: ${request.serverOrigin}`,
		`route: ${request.method.toUpperCase()} ${request.path}`,
		`timestamp: ${request.timestamp}`,
		`body: sha256:${toHex(await sha256(utf8.encode(request.body)))}`,
	].join('\n');
}

/** Sign a request with the account's Ed25519 signing key: the value of the SIGNATURE header. */
export async function signRequest(
	request: RequestToSign & {timestamp?: number},
	signingPrivateKey: PrivateKey,
): Promise<string> {
	const seed = toPrivateKeyBytes(signingPrivateKey);
	if (seed.length !== 32) {
		throw new Error(`an Ed25519 private key is 32 bytes, got ${seed.length}`);
	}
	const timestamp = request.timestamp ?? Date.now();
	const message = utf8.encode(await requestMessage({...request, timestamp}));
	const signature = await ed25519Sign(message, seed);
	return `${timestamp}:${bytesToHex(ed25519PublicKey(seed))}:${bytesToHex(signature)}`;
}

/** A SIGNATURE header's parts. Its key is a claim: nothing is verified yet. */
export type ParsedRequestSignature = {timestamp: number; publicKey: Key; signature: `0x${string}`};

/**
 * The parts of a SIGNATURE header (`<timestamp ms>:<Ed25519 public key hex>:<signature hex>`),
 * or `undefined` when it is malformed. The key it names is only a claim, for a
 * service to look up the account it registered; `verifyRequestSignature` checks it.
 */
export function parseRequestSignature(header: string): ParsedRequestSignature | undefined {
	const parts = typeof header === 'string' ? header.split(':') : [];
	if (
		parts.length !== 3 ||
		!/^[0-9]{1,16}$/.test(parts[0]) ||
		!/^[0-9a-fA-F]{64}$/.test(parts[1]) ||
		!/^[0-9a-fA-F]{128}$/.test(parts[2])
	) {
		return undefined;
	}
	const timestamp = Number(parts[0]);
	if (!Number.isSafeInteger(timestamp)) {
		return undefined;
	}
	return {
		timestamp,
		publicKey: `0x${parts[1].toLowerCase()}`,
		signature: `0x${parts[2].toLowerCase()}`,
	};
}

/** The clock `now` names (a fixed time, or a clock to read), else the system's. */
function readClock(now: number | (() => number) | undefined): number {
	return typeof now === 'function' ? now() : (now ?? Date.now());
}

function isFresh(timestamp: number, options?: {now?: number | (() => number); maxAgeMs?: number}): boolean {
	return Math.abs(readClock(options?.now) - timestamp) <= (options?.maxAgeMs ?? DEFAULT_MAX_REQUEST_AGE_MS);
}

export type CheckedRequest =
	{ok: true; publicKey: Key; timestamp: number} | {ok: false; reason: 'malformed' | 'expired' | 'not-authorized'};

/**
 * The stateful check, for a service that keeps a key directory: is this
 * request signed by `publicKey` (a key the service registered after checking
 * its ownership proof once)? `malformed` when the header cannot be parsed;
 * `expired` when its timestamp is further than `maxAgeMs` from `now`;
 * `not-authorized` when the header names another key or the signature does not
 * verify for this request (another server, route or body). A server that must
 * refuse a replay within the window keeps the signatures it accepted for that long.
 */
export async function verifyRequestSignature(
	request: RequestToSign & {signature: string; publicKey: Key},
	options?: {now?: number | (() => number); maxAgeMs?: number},
): Promise<CheckedRequest> {
	const parsed = parseRequestSignature(request.signature);
	if (!parsed) {
		return {ok: false, reason: 'malformed'};
	}
	if (!isFresh(parsed.timestamp, options)) {
		return {ok: false, reason: 'expired'};
	}
	if (typeof request.publicKey !== 'string' || parsed.publicKey !== request.publicKey.toLowerCase()) {
		return {ok: false, reason: 'not-authorized'};
	}
	const message = utf8.encode(await requestMessage({...request, timestamp: parsed.timestamp}));
	const valid = await ed25519Verify(
		hexToBytes(parsed.signature.slice(2)),
		message,
		hexToBytes(parsed.publicKey.slice(2)),
	);
	if (!valid) {
		return {ok: false, reason: 'not-authorized'};
	}
	return {ok: true, publicKey: parsed.publicKey, timestamp: parsed.timestamp};
}

export type VerifiedRequest =
	| {ok: true; address: Address; publicKey: Key; timestamp: number; via: 'ecdsa' | 'contract'; block?: bigint}
	| {ok: false; reason: 'not-authorized'; account?: 'eoa' | 'contract' | 'counterfactual'; block?: bigint}
	| {ok: false; reason: 'malformed' | 'expired' | 'unavailable'};

/**
 * Both proofs together, for a stateless service: does this request, signed by
 * the key set's signing key, speak for `address` in the app at `appOrigin`
 * (passed as the wallet signed it, never rebuilt here)? The ownership proof is
 * checked by `verifyAccount`, with the same `chain` and `policy`. `malformed`
 * when the header, the key set or the ownership signature cannot be parsed;
 * `expired` outside the time window; `not-authorized` when they are well formed
 * but do not prove `address` (another account's proof, a proof for another app
 * origin or another key set, a request signed by another key, or for another
 * server, route or body); `unavailable` (only with a `chain`) when the chain's
 * RPC failed, which a service must not answer as forbidden.
 *
 * The time window is checked before the ownership proof and again after it,
 * since a chain read can take a while: a request accepted is fresh at the END
 * of verification. `now` is the system clock unless given, as a time or as a
 * clock to read (a fixed time makes the second check the same as the first).
 * A server refusing replays keeps each accepted signature until its timestamp
 * plus `maxAgeMs`, measured from when verification ended (keeping it for twice
 * `maxAgeMs` is a safe rule).
 */
export async function verifyRequest(
	request: RequestToSign & {
		signature: string;
		appOrigin: string;
		address: string;
		keySet: PublicKeySet;
		ownershipSignature: `0x${string}`;
	},
	options?: {now?: number | (() => number); maxAgeMs?: number} & VerificationOptions,
): Promise<VerifiedRequest> {
	checkedOptions(options);
	let signingKey: Key;
	try {
		signingKey = `0x${taggedKeys(request.keySet).signing.slice('ed25519:0x'.length)}`;
	} catch {
		return {ok: false, reason: 'malformed'};
	}
	const checked = await verifyRequestSignature({...request, publicKey: signingKey}, options);
	if (!checked.ok) {
		return checked;
	}
	const account = await verifyAccount(
		{
			address: request.address,
			appOrigin: request.appOrigin,
			keySet: request.keySet,
			ownershipSignature: request.ownershipSignature,
		},
		options,
	);
	if (!account.ok) {
		return account;
	}
	// The ownership check may have read the chain for a while: a request at the window's edge is
	// fresh only if it still is now, or a replay could outlive a once-only store kept for maxAgeMs.
	if (!isFresh(checked.timestamp, options)) {
		return {ok: false, reason: 'expired'};
	}
	return {
		ok: true,
		address: request.address.toLowerCase() as Address,
		publicKey: checked.publicKey,
		timestamp: checked.timestamp,
		via: account.via,
		...(account.via === 'contract' && account.block !== undefined ? {block: account.block} : {}),
	};
}
