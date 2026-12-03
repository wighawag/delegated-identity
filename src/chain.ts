// What `verifyAccount` asks of a chain, for an account whose authority is code (a Safe, a 4337 or
// 7702 account, a frame-transaction or post-quantum account): ERC-1271, and ERC-6492 for one not
// deployed yet. No RPC dependency: the caller passes a `ChainReader` over whatever client it has.

import {bytesToHex, hexToBytes} from '@noble/hashes/utils';
import {ACCOUNT_SIGNATURE_CHECK_BYTECODE} from './account-signature-check.js';

type Hex = `0x${string}`;

/**
 * What `verifyAccount` reads of the identity chain, over any client or a bare JSON-RPC fetch
 * (`jsonRpcChainReader` is one). `block` is a block number to read at, `undefined` for the latest.
 *
 * - `getCode(address, block)`: `eth_getCode`; `undefined`, `'0x'` or `''` for no code.
 * - `call({to, data, gas, block})`: `eth_call`, resolving to the return data (or to `{data}`, as
 *   viem's `client.call` does). delegated-identity only makes calls with no `to` (a creation call,
 *   the `data` being init code that is never deployed), which never revert on the account's answer:
 *   so a reader needs no revert handling, and any rejection is the RPC's. The identity chain's nodes
 *   must run such calls (any EVM chain does; a chain that cannot run arbitrary init code in
 *   `eth_call` cannot be an identity chain). Pass `gas` on as the call's gas limit: a post-quantum
 *   signature check can need millions, and providers cap `eth_call` gas.
 * - `blockNumber()` (optional): `eth_blockNumber`. With it, a contract check reads at that block and
 *   reports it (`block` in the verdict); without it, at the latest, reporting none.
 * - `chainId` (optional): names the chain in a `VerificationCache`'s keys, so readers of one chain
 *   share entries. It must be the RPC's actual chain (`jsonRpcChainReader` checks it): a reader
 *   that names the wrong one would fill the cache for that chain. Without it, the reader object
 *   itself names the chain.
 *
 * Every method REJECTS when the RPC fails, including a node that cannot read an old block (no
 * archive): the verdict is then `unavailable`, never `not-authorized`.
 *
 * Over viem:
 * `{getCode: (address, block) => client.getCode({address, blockNumber: block}),
 *   call: ({block, ...request}) => client.call({...request, blockNumber: block}),
 *   blockNumber: () => client.getBlockNumber({cacheTime: 0}), chainId}`.
 */
export type ChainReader = {
	getCode(address: Hex, block?: bigint): Promise<Hex | undefined>;
	call(request: {to?: Hex; data: Hex; gas?: bigint; block?: bigint}): Promise<Hex | undefined | {data?: Hex}>;
	blockNumber?(): Promise<bigint>;
	chainId?: number;
};

/** The gas limit `verifyAccount` passes with its `eth_call` unless told otherwise. */
export const DEFAULT_VERIFICATION_GAS = 30_000_000n;

/**
 * The most init code a creation call may carry (EIP-3860, enforced in `eth_call` too): the check's
 * code, the signature and an ERC-6492 factory call together. A signature too long to fit cannot be
 * checked, and is `malformed`.
 */
export const MAX_INIT_CODE_SIZE = 49_152;

/** ERC-6492's suffix: a signature ending in it wraps `abi.encode(factory, factoryCalldata, signature)`. */
export const ERC6492_SUFFIX = '6492649264926492649264926492649264926492649264926492649264926492';

/** An ERC-6492 wrapper's parts. */
export type Erc6492Signature = {factory: Hex; factoryCalldata: Hex; signature: Hex};

function word(bytes: Uint8Array, offset: number): bigint {
	if (offset + 32 > bytes.length) {
		throw new Error('out of bounds');
	}
	return BigInt(`0x${bytesToHex(bytes.subarray(offset, offset + 32))}`);
}

function dynamicBytes(bytes: Uint8Array, head: number): Uint8Array {
	const offset = word(bytes, head);
	if (offset > BigInt(bytes.length)) {
		throw new Error('out of bounds');
	}
	const length = word(bytes, Number(offset));
	const start = Number(offset) + 32;
	if (length > BigInt(bytes.length - start)) {
		throw new Error('out of bounds');
	}
	return bytes.subarray(start, start + Number(length));
}

/**
 * The parts of an ERC-6492 signature, `undefined` when `signature` does not end in the suffix.
 * Throws when it does but its prefix is not `abi.encode(address, bytes, bytes)`.
 */
export function unwrapErc6492(signature: Hex): Erc6492Signature | undefined {
	if (signature.length < 66 || signature.slice(-64).toLowerCase() !== ERC6492_SUFFIX) {
		return undefined;
	}
	const bytes = hexToBytes(signature.slice(2, -64));
	const factory = word(bytes, 0);
	if (factory >> 160n !== 0n) {
		throw new Error('an ERC-6492 factory is an address');
	}
	return {
		factory: `0x${factory.toString(16).padStart(40, '0')}`,
		factoryCalldata: `0x${bytesToHex(dynamicBytes(bytes, 32))}`,
		signature: `0x${bytesToHex(dynamicBytes(bytes, 64))}`,
	};
}

function padded(bytes: Uint8Array): string {
	const hex = bytesToHex(bytes);
	return hex.padEnd(Math.ceil(hex.length / 64) * 64, '0');
}

function uint(n: number | bigint): string {
	return BigInt(n).toString(16).padStart(64, '0');
}

/** The `eth_call` data: the check's creation code and its ABI-encoded constructor arguments. */
export function accountSignatureCheckCall(request: {
	account: Hex;
	hash: Uint8Array;
	signature: Hex;
	factory?: Hex;
	factoryCalldata?: Hex;
}): Hex {
	const signature = hexToBytes(request.signature.slice(2));
	const factoryCalldata = hexToBytes((request.factoryCalldata ?? '0x').slice(2));
	const signatureTail = uint(signature.length) + padded(signature);
	const head = 5 * 32;
	return `${ACCOUNT_SIGNATURE_CHECK_BYTECODE}${[
		request.account.slice(2).toLowerCase().padStart(64, '0'),
		bytesToHex(request.hash),
		uint(head),
		(request.factory ?? '0x').slice(2).toLowerCase().padStart(64, '0'),
		uint(head + signatureTail.length / 2),
		signatureTail,
		uint(factoryCalldata.length) + padded(factoryCalldata),
	].join('')}`;
}

/**
 * Whether the contract account accepts `signature` over `hash` (ERC-1271, after the ERC-6492
 * factory call when there is one); `'too-large'`, without a call, when the check cannot carry it
 * (`MAX_INIT_CODE_SIZE`). Rejects when the RPC fails or answers something the check cannot have
 * returned.
 */
export async function isValidContractSignature(
	chain: ChainReader,
	request: {account: Hex; hash: Uint8Array; signature: Hex; factory?: Hex; factoryCalldata?: Hex},
	gas: bigint,
	block: bigint | undefined,
): Promise<boolean | 'too-large'> {
	const call = accountSignatureCheckCall(request);
	if ((call.length - 2) / 2 > MAX_INIT_CODE_SIZE) {
		return 'too-large';
	}
	const response = await chain.call(block === undefined ? {data: call, gas} : {data: call, gas, block});
	const data = typeof response === 'object' && response !== null ? response.data : response;
	if (data === '0x01') {
		return true;
	}
	if (data === '0x00') {
		return false;
	}
	throw new Error(`the account signature check cannot return ${String(data).slice(0, 80)}`);
}
