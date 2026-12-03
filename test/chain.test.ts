// verifyAccount against a real EVM: @ethereumjs/evm in process (no port, no network), with the Safe
// 1.4.1 contracts deployed from their published artifacts. The Safe signatures are computed here
// independently of the library (viem's EIP-712 and EIP-191 hashing, the owners' keys), and checked by
// the Safe's own code.

import {beforeAll, describe, expect, it} from 'vitest';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {createEVM, type EVM} from '@ethereumjs/evm';
import {createAddressFromString} from '@ethereumjs/util';
import {
	concat,
	createPublicClient,
	custom,
	encodeAbiParameters,
	encodeFunctionData,
	getContractAddress,
	hashMessage,
	hashTypedData,
	keccak256,
	encodePacked,
	zeroAddress,
	type Abi,
	type Hex,
} from 'viem';
import {generatePrivateKey, privateKeyToAccount, sign} from 'viem/accounts';
import {bytesToHex, hexToBytes} from '@noble/hashes/utils';
import solc from 'solc';
import {
	DEFAULT_VERIFICATION_GAS,
	deriveKeySet,
	originPublicKeyPublicationMessage,
	signRequest,
	verifyAccount,
	verifyRequest,
	type ChainReader,
	type KeySet,
} from '../src/index.js';
import {ACCOUNT_SIGNATURE_CHECK_BYTECODE} from '../src/account-signature-check.js';
import {unwrapErc6492} from '../src/chain.js';
// @ts-expect-error a plain .mjs script, untyped
import {compileAccountSignatureCheck} from '../scripts/account-signature-check.mjs';

const APP = 'https://game.example';
const CHAIN_ID = 1n; // the in-process EVM's chain (mainnet's id)
const MAGIC_6492 = `0x${'6492'.repeat(16)}` as const;

const require = createRequire(import.meta.url);
function artifact(path: string): {abi: Abi; bytecode: Hex} {
	return JSON.parse(
		readFileSync(require.resolve(`@safe-global/safe-contracts/build/artifacts/contracts/${path}`), 'utf8'),
	);
}
const SAFE = artifact('Safe.sol/Safe.json');
const PROXY = artifact('proxies/SafeProxy.sol/SafeProxy.json');
const PROXY_FACTORY = artifact('proxies/SafeProxyFactory.sol/SafeProxyFactory.json');
const FALLBACK_HANDLER = artifact('handler/CompatibilityFallbackHandler.sol/CompatibilityFallbackHandler.json');

// Test accounts whose code is scripted: the fallback answers `response` raw, reverts, burns all its
// gas, or returns a megabyte of zeros.
const SCRIPTED_SOURCE = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Scripted {
	bytes response;
	uint8 mode;
	constructor(bytes memory r, uint8 m) { response = r; mode = m; }
	fallback(bytes calldata) external returns (bytes memory) {
		if (mode == 1) revert("no");
		if (mode == 2) { while (true) {} }
		if (mode == 3) { assembly { return(0, 1000000) } }
		return response;
	}
}
// An account that accepts once prepared: prepare() is the permissionless call an ERC-6492 wrapper
// may name for an account already deployed.
contract Preparable {
	bool prepared;
	function prepare() external { prepared = true; }
	function isValidSignature(bytes32, bytes calldata) external view returns (bytes4) {
		return prepared ? bytes4(0x1626ba7e) : bytes4(0);
	}
}`;

function compileTestContracts(): {scripted: Hex; preparable: Hex} {
	const output = JSON.parse(
		solc.compile(
			JSON.stringify({
				language: 'Solidity',
				sources: {'Scripted.sol': {content: SCRIPTED_SOURCE}},
				settings: {evmVersion: 'paris', outputSelection: {'*': {'*': ['evm.bytecode.object']}}},
			}),
		),
	);
	const contracts = output.contracts['Scripted.sol'];
	return {
		scripted: `0x${contracts.Scripted.evm.bytecode.object}`,
		preparable: `0x${contracts.Preparable.evm.bytecode.object}`,
	};
}

const DEPLOYER = createAddressFromString(`0x${'d0'.repeat(20)}`);

class Chain {
	calls: {to?: Hex; gas?: bigint}[] = [];
	getCodeCalls = 0;
	constructor(readonly evm: EVM) {}

	static async create(): Promise<Chain> {
		return new Chain(await createEVM());
	}

	async deploy(bytecode: Hex, args: Hex = '0x'): Promise<Hex> {
		const result = await this.evm.runCall({
			caller: DEPLOYER,
			data: hexToBytes(concat([bytecode, args]).slice(2)),
			gasLimit: 30_000_000n,
		});
		if (result.execResult.exceptionError || !result.createdAddress) {
			throw new Error(`deployment failed: ${result.execResult.exceptionError?.error}`);
		}
		return result.createdAddress.toString() as Hex;
	}

	/** A transaction: its effects stay. */
	async send(to: Hex, data: Hex): Promise<Hex> {
		const result = await this.evm.runCall({
			caller: DEPLOYER,
			to: createAddressFromString(to),
			data: hexToBytes(data.slice(2)),
			gasLimit: 30_000_000n,
		});
		if (result.execResult.exceptionError) {
			throw new Error(`transaction failed: ${result.execResult.exceptionError.error}`);
		}
		return `0x${bytesToHex(result.execResult.returnValue)}`;
	}

	async setCode(address: Hex, code: Hex): Promise<void> {
		await this.evm.stateManager.putCode(createAddressFromString(address), hexToBytes(code.slice(2)));
	}

	/** A `ChainReader` as a service would write it over `eth_getCode` / `eth_call`: a revert rejects. */
	reader(): ChainReader {
		return {
			getCode: async (address) => {
				this.getCodeCalls++;
				const code = await this.evm.stateManager.getCode(createAddressFromString(address));
				return code.length === 0 ? undefined : `0x${bytesToHex(code)}`;
			},
			call: async ({to, data, gas}) => {
				this.calls.push({to, gas});
				const stateManager = this.evm.stateManager;
				await stateManager.checkpoint();
				try {
					const result = await this.evm.runCall({
						caller: createAddressFromString(zeroAddress),
						to: to ? createAddressFromString(to) : undefined,
						data: hexToBytes(data.slice(2)),
						gasLimit: gas ?? 50_000_000n,
					});
					if (result.execResult.exceptionError) {
						throw new Error(`execution reverted: ${result.execResult.exceptionError.error}`);
					}
					return `0x${bytesToHex(result.execResult.returnValue)}`;
				} finally {
					await stateManager.revert();
				}
			},
		};
	}
}

type Owner = ReturnType<typeof privateKeyToAccount> & {privateKey: Hex};
function newOwner(): Owner {
	const privateKey = generatePrivateKey();
	return Object.assign(privateKeyToAccount(privateKey), {privateKey});
}

function publication(keySet: KeySet = deriveKeySet(generatePrivateKey())) {
	return {keySet, message: originPublicKeyPublicationMessage(APP, keySet)};
}

/** The hash a Safe's owners sign for a message the Safe signs (EIP-712 `SafeMessage`, the Safe's domain). */
function safeMessageHash(safe: Hex, message: string): Hex {
	return hashTypedData({
		domain: {chainId: CHAIN_ID, verifyingContract: safe},
		types: {SafeMessage: [{name: 'message', type: 'bytes'}]},
		primaryType: 'SafeMessage',
		message: {message: encodeAbiParameters([{type: 'bytes32'}], [hashMessage(message)])},
	});
}

/** The Safe's signature: each signing owner's ECDSA signature over the SafeMessage hash, by ascending owner address. */
async function safeSignature(safe: Hex, message: string, signers: Owner[]): Promise<Hex> {
	const hash = safeMessageHash(safe, message);
	const sorted = [...signers].sort((a, b) => (BigInt(a.address) < BigInt(b.address) ? -1 : 1));
	return concat(await Promise.all(sorted.map((owner) => sign({hash, privateKey: owner.privateKey, to: 'hex'}))));
}

let chain: Chain;
let singleton: Hex;
let factory: Hex;
let fallbackHandler: Hex;
let checkBytecode: Hex;
let scriptedBytecode: Hex;
let preparableBytecode: Hex;

/** A Safe's deployment: its address (CREATE2, computed here) and the factory call that deploys it. */
function safeDeployment(owners: Owner[], threshold: number, saltNonce = 0n) {
	const initializer = encodeFunctionData({
		abi: SAFE.abi,
		functionName: 'setup',
		args: [
			owners.map((owner) => owner.address),
			BigInt(threshold),
			zeroAddress,
			'0x',
			fallbackHandler,
			zeroAddress,
			0n,
			zeroAddress,
		],
	});
	const factoryCalldata = encodeFunctionData({
		abi: PROXY_FACTORY.abi,
		functionName: 'createProxyWithNonce',
		args: [singleton, initializer, saltNonce],
	});
	const address = getContractAddress({
		opcode: 'CREATE2',
		from: factory,
		salt: keccak256(encodePacked(['bytes32', 'uint256'], [keccak256(initializer), saltNonce])),
		bytecode: concat([PROXY.bytecode, encodeAbiParameters([{type: 'address'}], [singleton])]),
	}).toLowerCase() as Hex;
	return {address, factoryCalldata};
}

async function deploySafe(owners: Owner[], threshold: number, saltNonce = 0n): Promise<Hex> {
	const {address, factoryCalldata} = safeDeployment(owners, threshold, saltNonce);
	await chain.send(factory, factoryCalldata);
	expect(await chain.reader().getCode(address)).toBeDefined();
	return address;
}

function wrap6492(factoryAddress: Hex, factoryCalldata: Hex, signature: Hex): Hex {
	return concat([
		encodeAbiParameters(
			[{type: 'address'}, {type: 'bytes'}, {type: 'bytes'}],
			[factoryAddress, factoryCalldata, signature],
		),
		MAGIC_6492,
	]);
}

async function deployScripted(response: Hex, mode = 0): Promise<Hex> {
	return chain.deploy(scriptedBytecode, encodeAbiParameters([{type: 'bytes'}, {type: 'uint8'}], [response, mode]));
}

beforeAll(async () => {
	checkBytecode = compileAccountSignatureCheck();
	({scripted: scriptedBytecode, preparable: preparableBytecode} = compileTestContracts());
	chain = await Chain.create();
	singleton = await chain.deploy(SAFE.bytecode);
	factory = await chain.deploy(PROXY_FACTORY.bytecode);
	fallbackHandler = await chain.deploy(FALLBACK_HANDLER.bytecode);
}, 60_000);

describe('the account signature check', () => {
	it('is the compiled contracts/AccountSignatureCheck.sol, byte for byte', () => {
		expect(ACCOUNT_SIGNATURE_CHECK_BYTECODE).toBe(checkBytecode);
	});
});

describe('a Safe', () => {
	it('computes the SafeMessage hash as the Safe does', async () => {
		const owners = [newOwner()];
		const safe = await deploySafe(owners, 1, 100n);
		const {message} = publication();
		const data = encodeFunctionData({
			abi: FALLBACK_HANDLER.abi,
			functionName: 'getMessageHashForSafe',
			args: [safe, encodeAbiParameters([{type: 'bytes32'}], [hashMessage(message)])],
		});
		expect(await chain.reader().call({to: fallbackHandler, data})).toBe(safeMessageHash(safe, message));
	});

	it('1-of-1: its owner signs for it, and the Safe decides', async () => {
		const owner = newOwner();
		const safe = await deploySafe([owner], 1, 1n);
		const {keySet, message} = publication();
		const proof = {
			address: safe,
			appOrigin: APP,
			keySet,
			ownershipSignature: await safeSignature(safe, message, [owner]),
		};
		expect(await verifyAccount(proof, {chain: chain.reader()})).toEqual({ok: true, via: 'contract'});
		// the address as a wallet hands it out, checksummed
		expect(
			await verifyAccount(
				{...proof, address: privateKeyToAccount(generatePrivateKey()).address},
				{chain: chain.reader()},
			),
		).toEqual({ok: false, reason: 'not-authorized'});
	});

	it('1-of-1: refuses a proof for another key set or origin, a non-owner, and the owner speaking as an EOA', async () => {
		const owner = newOwner();
		const safe = await deploySafe([owner], 1, 2n);
		const {keySet, message} = publication();
		const reader = chain.reader();
		const other = publication();
		expect(
			await verifyAccount(
				{address: safe, appOrigin: APP, keySet, ownershipSignature: await safeSignature(safe, other.message, [owner])},
				{chain: reader},
			),
		).toEqual({ok: false, reason: 'not-authorized'});
		expect(
			await verifyAccount(
				{
					address: safe,
					appOrigin: 'https://other.example',
					keySet,
					ownershipSignature: await safeSignature(safe, message, [owner]),
				},
				{chain: reader},
			),
		).toEqual({ok: false, reason: 'not-authorized'});
		expect(
			await verifyAccount(
				{address: safe, appOrigin: APP, keySet, ownershipSignature: await safeSignature(safe, message, [newOwner()])},
				{chain: reader},
			),
		).toEqual({ok: false, reason: 'not-authorized'});
		// the owner's own EIP-191 proof is the owner's, not the Safe's
		const ownerProof = await owner.signMessage({message});
		expect(
			await verifyAccount({address: safe, appOrigin: APP, keySet, ownershipSignature: ownerProof}, {chain: reader}),
		).toEqual({ok: false, reason: 'not-authorized'});
		expect(
			await verifyAccount(
				{address: owner.address, appOrigin: APP, keySet, ownershipSignature: ownerProof},
				{chain: reader},
			),
		).toEqual({ok: true, via: 'ecdsa'});
	});

	it('2-of-3: any two owners sign for it, one alone does not', async () => {
		const owners = [newOwner(), newOwner(), newOwner()];
		const safe = await deploySafe(owners, 2, 3n);
		const {keySet, message} = publication();
		const reader = chain.reader();
		for (const pair of [
			[owners[0], owners[1]],
			[owners[1], owners[2]],
			[owners[0], owners[2]],
		]) {
			const ownershipSignature = await safeSignature(safe, message, pair);
			expect(ownershipSignature.length).toBe(2 + 2 * 130);
			expect(await verifyAccount({address: safe, appOrigin: APP, keySet, ownershipSignature}, {chain: reader})).toEqual(
				{
					ok: true,
					via: 'contract',
				},
			);
		}
		expect(
			await verifyAccount(
				{address: safe, appOrigin: APP, keySet, ownershipSignature: await safeSignature(safe, message, [owners[0]])},
				{chain: reader},
			),
		).toEqual({ok: false, reason: 'not-authorized'});
		expect(
			await verifyAccount(
				{
					address: safe,
					appOrigin: APP,
					keySet,
					ownershipSignature: await safeSignature(safe, message, [owners[0], newOwner()]),
				},
				{chain: reader},
			),
		).toEqual({ok: false, reason: 'not-authorized'});
	});

	it('is not-authorized without a chain: ecrecover alone cannot speak for it', async () => {
		const owner = newOwner();
		const safe = await deploySafe([owner], 1, 4n);
		const {keySet, message} = publication();
		expect(
			await verifyAccount({
				address: safe,
				appOrigin: APP,
				keySet,
				ownershipSignature: await safeSignature(safe, message, [owner]),
			}),
		).toEqual({ok: false, reason: 'not-authorized'});
	});

	it('is accepted under the ecdsa-rejected policy, an EOA is not', async () => {
		const owner = newOwner();
		const safe = await deploySafe([owner], 1, 5n);
		const {keySet, message} = publication();
		const options = {chain: chain.reader(), policy: 'ecdsa-rejected'} as const;
		expect(
			await verifyAccount(
				{address: safe, appOrigin: APP, keySet, ownershipSignature: await safeSignature(safe, message, [owner])},
				options,
			),
		).toEqual({ok: true, via: 'contract'});
		expect(
			await verifyAccount(
				{address: owner.address, appOrigin: APP, keySet, ownershipSignature: await owner.signMessage({message})},
				options,
			),
		).toEqual({ok: false, reason: 'not-authorized'});
	});

	it('verifyRequest: a request signed by the key set a Safe published', async () => {
		const owners = [newOwner(), newOwner(), newOwner()];
		const safe = await deploySafe(owners, 2, 6n);
		const keySet = deriveKeySet(generatePrivateKey());
		const message = originPublicKeyPublicationMessage(APP, keySet);
		const request = {serverOrigin: 'https://push.example', method: 'POST', path: '/api/register', body: '{}'};
		const now = 1_800_000_000_000;
		const signed = {
			...request,
			signature: await signRequest({...request, timestamp: now}, keySet.signing.privateKey),
			appOrigin: APP,
			address: safe,
			keySet,
			ownershipSignature: await safeSignature(safe, message, owners.slice(1)),
		};
		expect(await verifyRequest(signed, {now, chain: chain.reader()})).toEqual({
			ok: true,
			address: safe,
			publicKey: keySet.signing.publicKey,
			timestamp: now,
			via: 'contract',
		});
		// without a chain, as before: a 2-of-3 Safe signature is not an ECDSA signature
		expect(await verifyRequest(signed, {now})).toEqual({ok: false, reason: 'malformed'});
		const broken: ChainReader = {
			getCode: () => Promise.reject(new Error('rpc down')),
			call: () => Promise.reject(new Error('rpc down')),
		};
		expect(await verifyRequest(signed, {now, chain: broken})).toEqual({ok: false, reason: 'unavailable'});
	});
});

describe('a counterfactual account (ERC-6492)', () => {
	it('an undeployed Safe signs through its factory call, and nothing is deployed', async () => {
		const owner = newOwner();
		const {address, factoryCalldata} = safeDeployment([owner], 1, 10n);
		const {keySet, message} = publication();
		const reader = chain.reader();
		expect(await reader.getCode(address)).toBeUndefined();
		const ownershipSignature = wrap6492(factory, factoryCalldata, await safeSignature(address, message, [owner]));
		expect(await verifyAccount({address, appOrigin: APP, keySet, ownershipSignature}, {chain: reader})).toEqual({
			ok: true,
			via: 'contract',
		});
		expect(await reader.getCode(address)).toBeUndefined();
		// a counterfactual account is code: accepted under ecdsa-rejected too
		expect(
			await verifyAccount(
				{address, appOrigin: APP, keySet, ownershipSignature},
				{chain: reader, policy: 'ecdsa-rejected'},
			),
		).toEqual({ok: true, via: 'contract'});
		// and nothing without a chain (not an ECDSA signature)
		expect(await verifyAccount({address, appOrigin: APP, keySet, ownershipSignature})).toEqual({
			ok: false,
			reason: 'malformed',
		});
	});

	it('the wrapper is unwrapped first, without asking getCode, and the same proof verifies once deployed', async () => {
		const owner = newOwner();
		const {address, factoryCalldata} = safeDeployment([owner], 1, 11n);
		const {keySet, message} = publication();
		const ownershipSignature = wrap6492(factory, factoryCalldata, await safeSignature(address, message, [owner]));
		const before = chain.getCodeCalls;
		expect(await verifyAccount({address, appOrigin: APP, keySet, ownershipSignature}, {chain: chain.reader()})).toEqual(
			{
				ok: true,
				via: 'contract',
			},
		);
		expect(chain.getCodeCalls).toBe(before);
		await chain.send(factory, factoryCalldata);
		expect(await verifyAccount({address, appOrigin: APP, keySet, ownershipSignature}, {chain: chain.reader()})).toEqual(
			{
				ok: true,
				via: 'contract',
			},
		);
	});

	it('refuses a wrong signature, and a factory call that deploys another account', async () => {
		const owner = newOwner();
		const {address, factoryCalldata} = safeDeployment([owner], 1, 12n);
		const {keySet, message} = publication();
		const reader = chain.reader();
		expect(
			await verifyAccount(
				{
					address,
					appOrigin: APP,
					keySet,
					ownershipSignature: wrap6492(factory, factoryCalldata, await safeSignature(address, message, [newOwner()])),
				},
				{chain: reader},
			),
		).toEqual({ok: false, reason: 'not-authorized'});
		const mallory = newOwner();
		const elsewhere = safeDeployment([mallory], 1, 12n);
		expect(
			await verifyAccount(
				{
					address,
					appOrigin: APP,
					keySet,
					ownershipSignature: wrap6492(
						factory,
						elsewhere.factoryCalldata,
						await safeSignature(address, message, [mallory]),
					),
				},
				{chain: reader},
			),
		).toEqual({ok: false, reason: 'not-authorized'});
		// a factory call that reverts
		expect(
			await verifyAccount(
				{
					address,
					appOrigin: APP,
					keySet,
					ownershipSignature: wrap6492(factory, '0xdeadbeef', await safeSignature(address, message, [owner])),
				},
				{chain: reader},
			),
		).toEqual({ok: false, reason: 'not-authorized'});
	});

	it('prepares a deployed account that does not accept yet, and survives a factory that burns its gas', async () => {
		const {keySet} = publication();
		const reader = chain.reader();
		const prepare = encodeFunctionData({
			abi: [{type: 'function', name: 'prepare', inputs: [], outputs: [], stateMutability: 'nonpayable'}],
			functionName: 'prepare',
		});
		const account = await chain.deploy(preparableBytecode);
		const proof = {address: account, appOrigin: APP, keySet, ownershipSignature: '0xabcd' as Hex};
		expect(await verifyAccount(proof, {chain: reader})).toEqual({ok: false, reason: 'not-authorized'});
		expect(
			await verifyAccount({...proof, ownershipSignature: wrap6492(account, prepare, '0xabcd')}, {chain: reader}),
		).toEqual({ok: true, via: 'contract'});
		// the preparation vanished with the eth_call
		expect(await verifyAccount(proof, {chain: reader})).toEqual({ok: false, reason: 'not-authorized'});
		const burner = await deployScripted('0x', 2);
		for (const gas of [DEFAULT_VERIFICATION_GAS, 1_000_000n]) {
			expect(
				await verifyAccount({...proof, ownershipSignature: wrap6492(burner, '0x', '0xabcd')}, {chain: reader, gas}),
			).toEqual({ok: false, reason: 'not-authorized'});
		}
	});

	it('is malformed when the wrapper does not decode', async () => {
		const {keySet} = publication();
		const address = privateKeyToAccount(generatePrivateKey()).address;
		for (const ownershipSignature of [
			MAGIC_6492,
			concat([`0x${'ff'.repeat(96)}`, MAGIC_6492]),
			concat([
				encodeAbiParameters([{type: 'uint256'}, {type: 'uint256'}, {type: 'uint256'}], [0n, 2n ** 64n, 0n]),
				MAGIC_6492,
			]),
		]) {
			expect(
				await verifyAccount({address, appOrigin: APP, keySet, ownershipSignature}, {chain: chain.reader()}),
			).toEqual({ok: false, reason: 'malformed'});
		}
		expect(unwrapErc6492(wrap6492(factory, '0x1234', '0xabcdef'))).toEqual({
			factory,
			factoryCalldata: '0x1234',
			signature: '0xabcdef',
		});
	});
});

describe('the account code decides alone', () => {
	const MAGIC_WORD = `0x1626ba7e${'00'.repeat(28)}` as const;

	async function verdict(account: Hex, ownershipSignature: Hex = `0x${'ab'.repeat(65)}`) {
		return verifyAccount(
			{address: account, appOrigin: APP, keySet: publication().keySet, ownershipSignature},
			{chain: chain.reader()},
		);
	}

	it('accepts what code accepts, a signature of any length, even none', async () => {
		const yes = await deployScripted(MAGIC_WORD);
		expect(await verdict(yes)).toEqual({ok: true, via: 'contract'});
		expect(await verdict(yes, '0x')).toEqual({ok: true, via: 'contract'});
		expect(await verdict(yes, `0x${'01'.repeat(5000)}`)).toEqual({ok: true, via: 'contract'});
	});

	it('accepts only the exact magic value in the first word', async () => {
		for (const response of [
			'0x1626ba7e', // 4 bytes, not a word
			`0x${'00'.repeat(28)}1626ba7e`, // right-aligned
			`0x1626ba7e${'00'.repeat(27)}01`, // dirty padding
			`0x20c13b0b${'00'.repeat(28)}`, // the legacy (bytes, bytes) magic
			`0x${'00'.repeat(32)}`,
			'0x',
		] as Hex[]) {
			expect(await verdict(await deployScripted(response))).toEqual({ok: false, reason: 'not-authorized'});
		}
	});

	it('is malformed past what one eth_call can carry (EIP-3860), without calling', async () => {
		const yes = await deployScripted(MAGIC_WORD);
		chain.calls = [];
		expect(await verdict(yes, `0x${'01'.repeat(47_000)}`)).toEqual({ok: true, via: 'contract'});
		expect(await verdict(yes, `0x${'01'.repeat(49_152)}`)).toEqual({ok: false, reason: 'malformed'});
		expect(chain.calls.length).toBe(1);
	});

	it('a revert, a gas burn or a megabyte of return data is not-authorized, never unavailable', async () => {
		for (const mode of [1, 2, 3]) {
			const account = await deployScripted(MAGIC_WORD, mode);
			expect(await verdict(account)).toEqual({ok: false, reason: 'not-authorized'});
			expect(
				await verifyAccount(
					{address: account, appOrigin: APP, keySet: publication().keySet, ownershipSignature: '0x'},
					{chain: chain.reader(), gas: 200_000n},
				),
			).toEqual({ok: false, reason: 'not-authorized'});
		}
	});

	it('a 7702 account: its delegated code decides, and the old key cannot speak for it once it has code', async () => {
		const wallet = newOwner();
		const {keySet, message} = publication();
		const proof = {
			address: wallet.address,
			appOrigin: APP,
			keySet,
			ownershipSignature: await wallet.signMessage({message}),
		};
		expect(await verifyAccount(proof, {chain: chain.reader()})).toEqual({ok: true, via: 'ecdsa'});
		// Delegated code runs on the account's own storage, so these implementations keep none:
		// one answers 32 zero bytes, the other the magic value.
		const no = `0x${'a0'.repeat(20)}` as Hex;
		await chain.setCode(no, '0x60206000f3');
		const yes = `0x${'a1'.repeat(20)}` as Hex;
		await chain.setCode(yes, '0x631626ba7e60e01b60005260206000f3');
		await chain.setCode(wallet.address, concat(['0xef0100', no]));
		expect(await verifyAccount(proof, {chain: chain.reader()})).toEqual({ok: false, reason: 'not-authorized'});
		await chain.setCode(wallet.address, concat(['0xef0100', yes]));
		expect(await verifyAccount(proof, {chain: chain.reader()})).toEqual({ok: true, via: 'contract'});
		// without a chain it is ecrecover, as before
		expect(await verifyAccount(proof)).toEqual({ok: true, via: 'ecdsa'});
	});
});

describe('the chain reader', () => {
	it('passes the gas limit, default or given, with a creation call', async () => {
		const yes = await deployScripted(`0x1626ba7e${'00'.repeat(28)}`);
		const proof = {address: yes, appOrigin: APP, keySet: publication().keySet, ownershipSignature: '0x' as Hex};
		chain.calls = [];
		await verifyAccount(proof, {chain: chain.reader()});
		await verifyAccount(proof, {chain: chain.reader(), gas: 5_000_000n});
		expect(chain.calls).toEqual([
			{to: undefined, gas: DEFAULT_VERIFICATION_GAS},
			{to: undefined, gas: 5_000_000n},
		]);
	});

	it('answers unavailable when getCode or call fails, or call answers nonsense', async () => {
		const wallet = newOwner();
		const {keySet, message} = publication();
		const proof = {
			address: wallet.address,
			appOrigin: APP,
			keySet,
			ownershipSignature: await wallet.signMessage({message}),
		};
		const fail = () => Promise.reject(new Error('rpc down'));
		expect(await verifyAccount(proof, {chain: {getCode: fail, call: fail}})).toEqual({
			ok: false,
			reason: 'unavailable',
		});
		const withCode = {getCode: async () => '0x60' as Hex};
		expect(await verifyAccount(proof, {chain: {...withCode, call: fail}})).toEqual({ok: false, reason: 'unavailable'});
		for (const answer of ['0x', '0x02', `0x${'00'.repeat(32)}`, undefined]) {
			expect(await verifyAccount(proof, {chain: {...withCode, call: async () => answer as Hex | undefined}})).toEqual({
				ok: false,
				reason: 'unavailable',
			});
		}
		// viem's client.call shape
		expect(await verifyAccount(proof, {chain: {...withCode, call: async () => ({data: '0x01' as Hex})}})).toEqual({
			ok: true,
			via: 'contract',
		});
	});
});

describe('over a viem client', () => {
	it('fits as the README writes it, through JSON-RPC', async () => {
		const reader = chain.reader();
		const client = createPublicClient({
			transport: custom({
				async request({method, params}: {method: string; params: any}) {
					if (method === 'eth_chainId') return '0x1';
					if (method === 'eth_getCode') return (await reader.getCode(params[0])) ?? '0x';
					if (method === 'eth_call') {
						const {to, data, gas} = params[0];
						return reader.call({to, data, gas: gas === undefined ? undefined : BigInt(gas)});
					}
					throw new Error(`unexpected ${method}`);
				},
			}),
		});
		const viemReader: ChainReader = {
			getCode: (address) => client.getCode({address}),
			call: (request) => client.call(request),
		};
		const owners = [newOwner(), newOwner(), newOwner()];
		const safe = await deploySafe(owners, 2, 20n);
		const {keySet, message} = publication();
		chain.calls = [];
		expect(
			await verifyAccount(
				{
					address: safe,
					appOrigin: APP,
					keySet,
					ownershipSignature: await safeSignature(safe, message, owners.slice(0, 2)),
				},
				{chain: viemReader},
			),
		).toEqual({ok: true, via: 'contract'});
		expect(chain.calls).toEqual([{to: undefined, gas: DEFAULT_VERIFICATION_GAS}]);
		const wallet = newOwner();
		expect(
			await verifyAccount(
				{address: wallet.address, appOrigin: APP, keySet, ownershipSignature: await wallet.signMessage({message})},
				{chain: viemReader},
			),
		).toEqual({ok: true, via: 'ecdsa'});
	});
});

describe('an EOA with a chain', () => {
	it('is ecrecover against the claimed address, getCode first', async () => {
		const wallet = newOwner();
		const {keySet, message} = publication();
		const ownershipSignature = await wallet.signMessage({message});
		const reader = chain.reader();
		const before = chain.getCodeCalls;
		expect(
			await verifyAccount({address: wallet.address, appOrigin: APP, keySet, ownershipSignature}, {chain: reader}),
		).toEqual({ok: true, via: 'ecdsa'});
		expect(chain.getCodeCalls).toBe(before + 1);
		expect(
			await verifyAccount({address: newOwner().address, appOrigin: APP, keySet, ownershipSignature}, {chain: reader}),
		).toEqual({ok: false, reason: 'not-authorized'});
		expect(
			await verifyAccount(
				{address: wallet.address, appOrigin: APP, keySet, ownershipSignature: '0x1234'},
				{chain: reader},
			),
		).toEqual({ok: false, reason: 'malformed'});
		expect(
			await verifyAccount({address: 'not an address', appOrigin: APP, keySet, ownershipSignature}, {chain: reader}),
		).toEqual({ok: false, reason: 'not-authorized'});
	});
});
