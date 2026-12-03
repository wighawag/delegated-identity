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
	createVerificationCache,
	deriveKeySet,
	jsonRpcChainReader,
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
const CODE_OK = {ok: true, via: 'contract', block: expect.any(BigInt)};
const REFUSED_BY_CODE = {ok: false, reason: 'not-authorized', account: 'contract', block: expect.any(BigInt)};
const REFUSED_COUNTERFACTUAL = {
	ok: false,
	reason: 'not-authorized',
	account: 'counterfactual',
	block: expect.any(BigInt),
};
const REFUSED_AS_EOA = {ok: false, reason: 'not-authorized', account: 'eoa'};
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

/** An in-process chain: every deployment, transaction or code change is a block, kept for reads at it. */
class Chain {
	calls: {to?: Hex; gas?: bigint; block?: bigint}[] = [];
	getCodeCalls = 0;
	blockNumberCalls = 0;
	/** blocks below this one are "pruned": reads at them fail, as on a node without archive */
	prunedBelow = 0n;
	readonly blocks: EVM['stateManager'][] = [];
	constructor(readonly evm: EVM) {}

	static async create(): Promise<Chain> {
		const chain = new Chain(await createEVM());
		await chain.mine();
		return chain;
	}

	get latest(): bigint {
		return BigInt(this.blocks.length - 1);
	}

	private async mine(): Promise<void> {
		const snapshot = this.evm.stateManager.shallowCopy();
		await snapshot.checkpoint(); // copies the accounts: later blocks cannot change this one
		this.blocks.push(snapshot);
	}

	private async stateAt(block: bigint | undefined): Promise<EVM> {
		if (block === undefined) {
			return this.evm;
		}
		if (block > this.latest) {
			throw new Error('header not found');
		}
		if (block < this.prunedBelow) {
			throw new Error('missing trie node');
		}
		return createEVM({stateManager: this.blocks[Number(block)].shallowCopy()});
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
		await this.mine();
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
		await this.mine();
		return `0x${bytesToHex(result.execResult.returnValue)}`;
	}

	async setCode(address: Hex, code: Hex): Promise<void> {
		await this.evm.stateManager.putCode(createAddressFromString(address), hexToBytes(code.slice(2)));
		await this.mine();
	}

	/** A `ChainReader` as a service would write it over `eth_getCode` / `eth_call` / `eth_blockNumber`. */
	reader(): ChainReader {
		return {
			getCode: async (address, block) => {
				this.getCodeCalls++;
				const evm = await this.stateAt(block);
				const code = await evm.stateManager.getCode(createAddressFromString(address));
				return code.length === 0 ? undefined : `0x${bytesToHex(code)}`;
			},
			call: async ({to, data, gas, block}) => {
				this.calls.push({to, gas, block});
				const evm = await this.stateAt(block);
				const stateManager = evm.stateManager;
				await stateManager.checkpoint();
				try {
					const result = await evm.runCall({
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
			blockNumber: async () => {
				this.blockNumberCalls++;
				return this.latest;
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

/** A Safe transaction (a call from the Safe), signed by `signers`, sent. */
async function execSafeTransaction(safe: Hex, data: Hex, signers: Owner[]): Promise<void> {
	const read = async (functionName: string, args: unknown[]) =>
		chain.reader().call({to: safe, data: encodeFunctionData({abi: SAFE.abi, functionName, args})}) as Promise<Hex>;
	const nonce = BigInt(await read('nonce', []));
	const params = [safe, 0n, data, 0, 0n, 0n, 0n, zeroAddress, zeroAddress] as const;
	const hash = (await read('getTransactionHash', [...params, nonce])) as Hex;
	const sorted = [...signers].sort((a, b) => (BigInt(a.address) < BigInt(b.address) ? -1 : 1));
	const signatures = concat(
		await Promise.all(sorted.map((owner) => sign({hash, privateKey: owner.privateKey, to: 'hex'}))),
	);
	const result = await chain.send(
		safe,
		encodeFunctionData({abi: SAFE.abi, functionName: 'execTransaction', args: [...params, signatures]}),
	);
	expect(BigInt(result)).toBe(1n);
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
		expect(await verifyAccount(proof, {chain: chain.reader()})).toEqual(CODE_OK);
		// the address as a wallet hands it out, checksummed
		expect(
			await verifyAccount(
				{...proof, address: privateKeyToAccount(generatePrivateKey()).address},
				{chain: chain.reader()},
			),
		).toEqual(REFUSED_AS_EOA);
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
		).toEqual(REFUSED_BY_CODE);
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
		).toEqual(REFUSED_BY_CODE);
		expect(
			await verifyAccount(
				{address: safe, appOrigin: APP, keySet, ownershipSignature: await safeSignature(safe, message, [newOwner()])},
				{chain: reader},
			),
		).toEqual(REFUSED_BY_CODE);
		// the owner's own EIP-191 proof is the owner's, not the Safe's
		const ownerProof = await owner.signMessage({message});
		expect(
			await verifyAccount({address: safe, appOrigin: APP, keySet, ownershipSignature: ownerProof}, {chain: reader}),
		).toEqual(REFUSED_BY_CODE);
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
				CODE_OK,
			);
		}
		expect(
			await verifyAccount(
				{address: safe, appOrigin: APP, keySet, ownershipSignature: await safeSignature(safe, message, [owners[0]])},
				{chain: reader},
			),
		).toEqual(REFUSED_BY_CODE);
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
		).toEqual(REFUSED_BY_CODE);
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
		).toEqual(CODE_OK);
		expect(
			await verifyAccount(
				{address: owner.address, appOrigin: APP, keySet, ownershipSignature: await owner.signMessage({message})},
				options,
			),
		).toEqual(REFUSED_AS_EOA);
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
			block: chain.latest,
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

describe('verifyRequest and a slow chain', () => {
	it('re-checks the window after the ownership check: a request at its edge expires during a slow read', async () => {
		const owners = [newOwner()];
		const safe = await deploySafe(owners, 1, 60n);
		const keySet = deriveKeySet(generatePrivateKey());
		const request = {serverOrigin: 'https://push.example', method: 'POST', path: '/api/register', body: '{}'};
		const sent = 1_800_000_000_000;
		const claim = {
			appOrigin: APP,
			address: safe,
			keySet,
			ownershipSignature: await safeSignature(safe, originPublicKeyPublicationMessage(APP, keySet), owners),
			signature: await signRequest({...request, timestamp: sent}, keySet.signing.privateKey),
		};
		let clock = sent + 59_000; // 1 s left in the 60 s window
		const real = chain.reader();
		const slow: ChainReader = {
			getCode: real.getCode,
			blockNumber: real.blockNumber,
			call: async (args) => {
				clock += 2_000; // the eth_call takes 2 s
				return real.call(args);
			},
		};
		expect(await verifyRequest({...request, ...claim}, {now: () => clock, chain: slow})).toEqual({
			ok: false,
			reason: 'expired',
		});
		clock = sent + 50_000;
		expect(await verifyRequest({...request, ...claim}, {now: () => clock, chain: slow})).toMatchObject({
			ok: true,
			via: 'contract',
		});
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
		expect(await verifyAccount({address, appOrigin: APP, keySet, ownershipSignature}, {chain: reader})).toEqual(
			CODE_OK,
		);
		expect(await reader.getCode(address)).toBeUndefined();
		// a counterfactual account is code: accepted under ecdsa-rejected too
		expect(
			await verifyAccount(
				{address, appOrigin: APP, keySet, ownershipSignature},
				{chain: reader, policy: 'ecdsa-rejected'},
			),
		).toEqual(CODE_OK);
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
			CODE_OK,
		);
		expect(chain.getCodeCalls).toBe(before);
		await chain.send(factory, factoryCalldata);
		expect(await verifyAccount({address, appOrigin: APP, keySet, ownershipSignature}, {chain: chain.reader()})).toEqual(
			CODE_OK,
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
		).toEqual(REFUSED_COUNTERFACTUAL);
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
		).toEqual(REFUSED_COUNTERFACTUAL);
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
		).toEqual(REFUSED_COUNTERFACTUAL);
	});

	it("says 'contract' only for an address with code: a wallet's 6492 claim is 'counterfactual'", async () => {
		const {keySet, message} = publication();
		const reader = chain.reader();
		const wallet = newOwner();
		for (const factoryAddress of [zeroAddress, factory]) {
			expect(
				await verifyAccount(
					{
						address: wallet.address,
						appOrigin: APP,
						keySet,
						ownershipSignature: wrap6492(factoryAddress, '0x', '0xabcd'),
					},
					{chain: reader},
				),
			).toEqual(REFUSED_COUNTERFACTUAL);
		}
		const owner = newOwner();
		const safe = await deploySafe([owner], 1, 13n);
		const {factoryCalldata} = safeDeployment([owner], 1, 13n);
		expect(
			await verifyAccount(
				{
					address: safe,
					appOrigin: APP,
					keySet,
					ownershipSignature: wrap6492(factory, factoryCalldata, await safeSignature(safe, message, [newOwner()])),
				},
				{chain: reader},
			),
		).toEqual(REFUSED_BY_CODE);
		// the code read fails: the refusal stands, without saying which
		const codeDown: ChainReader = {...reader, getCode: () => Promise.reject(new Error('down'))};
		expect(
			await verifyAccount(
				{address: wallet.address, appOrigin: APP, keySet, ownershipSignature: wrap6492(zeroAddress, '0x', '0xabcd')},
				{chain: codeDown},
			),
		).toEqual({ok: false, reason: 'not-authorized', block: expect.any(BigInt)});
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
		expect(await verifyAccount(proof, {chain: reader})).toEqual(REFUSED_BY_CODE);
		expect(
			await verifyAccount({...proof, ownershipSignature: wrap6492(account, prepare, '0xabcd')}, {chain: reader}),
		).toEqual(CODE_OK);
		// the preparation vanished with the eth_call
		expect(await verifyAccount(proof, {chain: reader})).toEqual(REFUSED_BY_CODE);
		const burner = await deployScripted('0x', 2);
		for (const gas of [DEFAULT_VERIFICATION_GAS, 1_000_000n]) {
			expect(
				await verifyAccount({...proof, ownershipSignature: wrap6492(burner, '0x', '0xabcd')}, {chain: reader, gas}),
			).toEqual(REFUSED_BY_CODE);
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
		expect(await verdict(yes)).toEqual(CODE_OK);
		expect(await verdict(yes, '0x')).toEqual(CODE_OK);
		expect(await verdict(yes, `0x${'01'.repeat(5000)}`)).toEqual(CODE_OK);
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
			expect(await verdict(await deployScripted(response))).toEqual(REFUSED_BY_CODE);
		}
	});

	it('is malformed past what one eth_call can carry (EIP-3860), without calling', async () => {
		const yes = await deployScripted(MAGIC_WORD);
		chain.calls = [];
		expect(await verdict(yes, `0x${'01'.repeat(47_000)}`)).toEqual(CODE_OK);
		expect(await verdict(yes, `0x${'01'.repeat(49_152)}`)).toEqual({ok: false, reason: 'malformed'});
		expect(chain.calls.length).toBe(1);
	});

	it('a revert, a gas burn or a megabyte of return data is not-authorized, never unavailable', async () => {
		for (const mode of [1, 2, 3]) {
			const account = await deployScripted(MAGIC_WORD, mode);
			expect(await verdict(account)).toEqual(REFUSED_BY_CODE);
			expect(
				await verifyAccount(
					{address: account, appOrigin: APP, keySet: publication().keySet, ownershipSignature: '0x'},
					{chain: chain.reader(), gas: 200_000n},
				),
			).toEqual(REFUSED_BY_CODE);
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
		expect(await verifyAccount(proof, {chain: chain.reader()})).toEqual(REFUSED_BY_CODE);
		await chain.setCode(wallet.address, concat(['0xef0100', yes]));
		expect(await verifyAccount(proof, {chain: chain.reader()})).toEqual(CODE_OK);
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
			{to: undefined, gas: DEFAULT_VERIFICATION_GAS, block: chain.latest},
			{to: undefined, gas: 5_000_000n, block: chain.latest},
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

/** A JSON-RPC node over the in-process chain: what a service's RPC endpoint answers. */
async function rpc(method: string, params: any[], chainId = 1n): Promise<unknown> {
	const reader = chain.reader();
	const block = (tag: string) => (tag === 'latest' || tag === undefined ? undefined : BigInt(tag));
	if (method === 'eth_chainId') return `0x${chainId.toString(16)}`;
	if (method === 'eth_blockNumber') return `0x${(await reader.blockNumber!()).toString(16)}`;
	if (method === 'eth_getCode') return (await reader.getCode(params[0], block(params[1]))) ?? '0x';
	if (method === 'eth_call') {
		const {to, data, gas} = params[0];
		return reader.call({to, data, gas: gas === undefined ? undefined : BigInt(gas), block: block(params[1])});
	}
	throw new Error(`unexpected ${method}`);
}

/** `fetch` over `rpc`, recording each request; a thrown error is a JSON-RPC error. */
function rpcFetch(log: {method: string; params: any[]}[] = [], chainId = 1n) {
	return async (_url: string, init: {body: string}) => {
		const {id, method, params} = JSON.parse(init.body);
		log.push({method, params});
		let body: unknown;
		try {
			body = {jsonrpc: '2.0', id, result: await rpc(method, params, chainId)};
		} catch (error) {
			body = {jsonrpc: '2.0', id, error: {code: -32000, message: (error as Error).message}};
		}
		return {ok: true, status: 200, json: async () => body};
	};
}

describe('over a viem client', () => {
	it('fits as the README writes it, through JSON-RPC', async () => {
		const client = createPublicClient({
			transport: custom({
				request: ({method, params}: {method: string; params: any}) => rpc(method, params),
			}),
		});
		const viemReader: ChainReader = {
			getCode: (address, block) => client.getCode({address, blockNumber: block}),
			call: ({block, ...request}) => client.call({...request, blockNumber: block}),
			blockNumber: () => client.getBlockNumber({cacheTime: 0}),
			chainId: 1,
		};
		const owners = [newOwner(), newOwner(), newOwner()];
		const safe = await deploySafe(owners, 2, 20n);
		const {keySet, message} = publication();
		const proof = {
			address: safe,
			appOrigin: APP,
			keySet,
			ownershipSignature: await safeSignature(safe, message, owners.slice(0, 2)),
		};
		chain.calls = [];
		expect(await verifyAccount(proof, {chain: viemReader})).toEqual({ok: true, via: 'contract', block: chain.latest});
		expect(chain.calls).toEqual([{to: undefined, gas: DEFAULT_VERIFICATION_GAS, block: chain.latest}]);
		const wallet = newOwner();
		expect(
			await verifyAccount(
				{address: wallet.address, appOrigin: APP, keySet, ownershipSignature: await wallet.signMessage({message})},
				{chain: viemReader},
			),
		).toEqual({ok: true, via: 'ecdsa'});
	});
});

describe('jsonRpcChainReader', () => {
	it('checks the chain id once, then reads code, block number and calls at a block', async () => {
		const log: {method: string; params: any[]}[] = [];
		const reader = jsonRpcChainReader({url: 'https://rpc.example/KEY', chainId: 1, fetch: rpcFetch(log)});
		expect(reader.chainId).toBe(1);
		const owners = [newOwner()];
		const safe = await deploySafe(owners, 1, 30n);
		const {keySet, message} = publication();
		const proof = {
			address: safe,
			appOrigin: APP,
			keySet,
			ownershipSignature: await safeSignature(safe, message, owners),
		};
		expect(await verifyAccount(proof, {chain: reader})).toEqual({ok: true, via: 'contract', block: chain.latest});
		expect(await verifyAccount(proof, {chain: reader, gas: 7_000_000n})).toEqual(CODE_OK);
		const block = `0x${chain.latest.toString(16)}`;
		expect(log.map((entry) => entry.method)).toEqual([
			'eth_chainId',
			'eth_getCode',
			'eth_blockNumber',
			'eth_call',
			'eth_getCode',
			'eth_blockNumber',
			'eth_call',
		]);
		expect(log[1].params).toEqual([safe, 'latest']);
		expect(log[3].params[1]).toBe(block);
		expect(log[3].params[0]).toEqual({data: expect.stringMatching(/^0x/), gas: '0x1c9c380'});
		expect(log[6].params[0].gas).toBe('0x6acfc0');
		// a gas set on the reader wins
		const capped = jsonRpcChainReader({url: 'https://rpc.example', chainId: 1, gas: 1_000_000n, fetch: rpcFetch(log)});
		log.length = 0;
		await verifyAccount(proof, {chain: capped, gas: 7_000_000n});
		expect(log.find((entry) => entry.method === 'eth_call')!.params[0].gas).toBe('0xf4240');
	});

	it('is unavailable on another chain, telling onError without the URL path, and on any RPC failure', async () => {
		const errors: Error[] = [];
		const wallet = newOwner();
		const {keySet, message} = publication();
		const proof = {
			address: wallet.address,
			appOrigin: APP,
			keySet,
			ownershipSignature: await wallet.signMessage({message}),
		};
		const wrongChain = jsonRpcChainReader({
			url: 'https://rpc.example/SECRET',
			chainId: 10,
			fetch: rpcFetch(),
			onError: (error) => errors.push(error),
		});
		expect(await verifyAccount(proof, {chain: wrongChain})).toEqual({ok: false, reason: 'unavailable'});
		expect(await verifyAccount(proof, {chain: wrongChain})).toEqual({ok: false, reason: 'unavailable'});
		expect(errors.length).toBe(2);
		expect(errors[0].message).toMatch(/chain 1, configured as 10/);
		expect(errors[0].message).not.toMatch(/SECRET/);
		const failing = (response: unknown, ok = true) =>
			jsonRpcChainReader({
				url: 'https://rpc.example',
				chainId: 1,
				fetch: async (url, init) =>
					JSON.parse(init.body).method === 'eth_chainId'
						? rpcFetch()(url, init)
						: {ok, status: ok ? 200 : 502, json: async () => response},
			});
		for (const reader of [
			failing({jsonrpc: '2.0', id: 1, error: {code: -32000, message: 'boom'}}),
			failing({jsonrpc: '2.0', id: 1, result: 42}),
			failing({jsonrpc: '2.0', id: 1}),
			failing(null),
			failing({}, false),
			jsonRpcChainReader({url: 'https://rpc.example', chainId: 1, fetch: () => Promise.reject(new Error('offline'))}),
		]) {
			expect(await verifyAccount(proof, {chain: reader})).toEqual({ok: false, reason: 'unavailable'});
		}
	});

	it('gives up on a stuck RPC after timeoutMs: unavailable, the request aborted', async () => {
		const errors: Error[] = [];
		const signals: AbortSignal[] = [];
		const wallet = newOwner();
		const {keySet, message} = publication();
		const proof = {
			address: wallet.address,
			appOrigin: APP,
			keySet,
			ownershipSignature: await wallet.signMessage({message}),
		};
		const stuck = (respectSignal: boolean) =>
			jsonRpcChainReader({
				url: 'https://rpc.example',
				chainId: 1,
				timeoutMs: 50,
				onError: (error) => errors.push(error),
				fetch: (url, init) => {
					if (JSON.parse(init.body).method === 'eth_chainId') return rpcFetch()(url, init);
					signals.push(init.signal!);
					return new Promise((_, reject) => {
						if (respectSignal) init.signal!.addEventListener('abort', () => reject(new Error('aborted')));
					});
				},
			});
		for (const respectSignal of [true, false]) {
			const started = Date.now();
			expect(await verifyAccount(proof, {chain: stuck(respectSignal)})).toEqual({ok: false, reason: 'unavailable'});
			expect(Date.now() - started).toBeLessThan(2_000);
		}
		expect(signals.every((signal) => signal.aborted)).toBe(true);
		expect(errors.map((error) => error.message)).toEqual([
			'eth_getCode: no answer within 50 ms',
			'eth_getCode: no answer within 50 ms',
		]);
		expect(() => jsonRpcChainReader({url: 'https://rpc.example', chainId: 1, timeoutMs: 0})).toThrow();
	});

	it('refuses a URL with credentials or that does not parse, and never reports the URL past its origin', async () => {
		for (const url of [
			'https://user:SECRET@rpc.example/',
			'https://SECRET@rpc.example',
			'not a url SECRET',
			'ftp://rpc.example/SECRET',
		]) {
			expect(() => jsonRpcChainReader({url, chainId: 1}), url).toThrow(/^(?!.*SECRET)/);
		}
		const errors: Error[] = [];
		const url = 'https://rpc.example/v2/SECRET?key=SECRET';
		const reader = jsonRpcChainReader({
			url,
			chainId: 1,
			onError: (error) => errors.push(error),
			// as Node's fetch does: the full URL in the message, and in the cause
			fetch: async () => {
				throw Object.assign(new TypeError(`fetch failed: ${url} and ${new URL(url).href}`), {cause: new Error(url)});
			},
		});
		await expect(reader.blockNumber!()).rejects.toThrow(/^(?!.*SECRET)/);
		expect(errors.length).toBe(1);
		expect(errors[0].message).toBe('fetch failed: https://rpc.example and https://rpc.example');
		expect(errors[0].cause).toBeUndefined();
	});

	it('asks eth_chainId again after it failed', async () => {
		let down = true;
		const reader = jsonRpcChainReader({
			url: 'https://rpc.example',
			chainId: 1,
			fetch: (url, init) => (down ? Promise.reject(new Error('offline')) : rpcFetch()(url, init)),
		});
		await expect(reader.blockNumber!()).rejects.toThrow('offline');
		down = false;
		expect(await reader.blockNumber!()).toBe(chain.latest);
	});
});

describe('at a block', () => {
	it('answers "was this valid at block B": a Safe that removed its signer verifies at B, not now', async () => {
		const [alice, bob] = [newOwner(), newOwner()];
		const safe = await deploySafe([alice, bob], 1, 40n);
		const {keySet, message} = publication();
		const proof = {
			address: safe,
			appOrigin: APP,
			keySet,
			ownershipSignature: await safeSignature(safe, message, [alice]),
		};
		const verified = await verifyAccount(proof, {chain: chain.reader()});
		expect(verified).toEqual({ok: true, via: 'contract', block: chain.latest});
		const atB = (verified as {block: bigint}).block;
		// alice is removed: the Safe calls removeOwner on itself, through a transaction bob signs
		const removal = encodeFunctionData({
			abi: SAFE.abi,
			functionName: 'removeOwner',
			args: ['0x0000000000000000000000000000000000000001', alice.address, 1n],
		});
		await execSafeTransaction(safe, removal, [bob]);
		const now = await verifyAccount(proof, {chain: chain.reader()});
		expect(now).toEqual({ok: false, reason: 'not-authorized', account: 'contract', block: chain.latest});
		expect(await verifyAccount(proof, {chain: chain.reader(), atBlock: atB})).toEqual({
			ok: true,
			via: 'contract',
			block: atB,
		});
		// before the Safe existed it was no one's: no code, and alice's Safe signature is not ECDSA for it
		expect(await verifyAccount(proof, {chain: chain.reader(), atBlock: 0n})).toEqual(REFUSED_AS_EOA);
	});

	it('reads getCode and the call at atBlock, and is unavailable where the node has pruned it', async () => {
		const owners = [newOwner()];
		const safe = await deploySafe(owners, 1, 41n);
		const {keySet, message} = publication();
		const proof = {
			address: safe,
			appOrigin: APP,
			keySet,
			ownershipSignature: await safeSignature(safe, message, owners),
		};
		const B = chain.latest;
		chain.calls = [];
		const before = chain.blockNumberCalls;
		expect(await verifyAccount(proof, {chain: chain.reader(), atBlock: B})).toEqual({
			ok: true,
			via: 'contract',
			block: B,
		});
		expect(chain.blockNumberCalls).toBe(before);
		expect(chain.calls).toEqual([{to: undefined, gas: DEFAULT_VERIFICATION_GAS, block: B}]);
		chain.prunedBelow = chain.latest + 1n;
		try {
			expect(await verifyAccount(proof, {chain: chain.reader(), atBlock: B})).toEqual({
				ok: false,
				reason: 'unavailable',
			});
		} finally {
			chain.prunedBelow = 0n;
		}
	});
});

describe('the verification cache', () => {
	function counting(reader: ChainReader) {
		const counts = {getCode: 0, call: 0, blockNumber: 0};
		const counted: ChainReader = {
			chainId: 1,
			getCode: (...args) => (counts.getCode++, reader.getCode(...args)),
			call: (request) => (counts.call++, reader.call(request)),
			blockNumber: () => (counts.blockNumber++, reader.blockNumber!()),
		};
		return {counts, counted};
	}

	it('reuses a contract verdict within its TTL, per message and signature, and code per address', async () => {
		let now = 0;
		const cache = createVerificationCache({now: () => now});
		const {counts, counted} = counting(chain.reader());
		const owners = [newOwner()];
		const safe = await deploySafe(owners, 1, 50n);
		const {keySet, message} = publication();
		const proof = {
			address: safe,
			appOrigin: APP,
			keySet,
			ownershipSignature: await safeSignature(safe, message, owners),
		};
		expect(await verifyAccount(proof, {chain: counted, cache})).toEqual(CODE_OK);
		expect(await verifyAccount(proof, {chain: counted, cache})).toEqual(CODE_OK);
		expect(counts).toEqual({getCode: 1, call: 1, blockNumber: 1});
		// another origin is another message: checked again (code still cached)
		expect(await verifyAccount({...proof, appOrigin: 'https://other.example'}, {chain: counted, cache})).toEqual(
			REFUSED_BY_CODE,
		);
		expect(counts).toEqual({getCode: 1, call: 2, blockNumber: 2});
		// the refusal lasts 5 s, the code 5 min, the acceptance 10 min
		now = 6_000;
		await verifyAccount({...proof, appOrigin: 'https://other.example'}, {chain: counted, cache});
		expect(counts.call).toBe(3);
		now = 299_000;
		await verifyAccount(proof, {chain: counted, cache});
		expect(counts).toEqual({getCode: 1, call: 3, blockNumber: 3});
		now = 301_000;
		await verifyAccount(proof, {chain: counted, cache});
		expect(counts).toEqual({getCode: 2, call: 3, blockNumber: 3});
		now = 600_500;
		await verifyAccount(proof, {chain: counted, cache});
		expect(counts).toEqual({getCode: 2, call: 4, blockNumber: 4});
	});

	it('never caches unavailable, keeps atBlock verdicts past the TTLs, and is bounded', async () => {
		let now = 0;
		const cache = createVerificationCache({now: () => now, maxEntries: 3});
		const owners = [newOwner()];
		const safe = await deploySafe(owners, 1, 51n);
		const {keySet, message} = publication();
		const proof = {
			address: safe,
			appOrigin: APP,
			keySet,
			ownershipSignature: await safeSignature(safe, message, owners),
		};
		let fail = true;
		const real = chain.reader();
		const flaky: ChainReader = {
			chainId: 1,
			getCode: (...args) => (fail ? Promise.reject(new Error('down')) : real.getCode(...args)),
			call: (request) => (fail ? Promise.reject(new Error('down')) : real.call(request)),
			blockNumber: () => real.blockNumber!(),
		};
		expect(await verifyAccount(proof, {chain: flaky, cache})).toEqual({ok: false, reason: 'unavailable'});
		fail = false;
		expect(await verifyAccount(proof, {chain: flaky, cache})).toEqual(CODE_OK);
		const {counts, counted} = counting(real);
		const B = chain.latest;
		await verifyAccount(proof, {chain: counted, cache, atBlock: B});
		now = 10 ** 9;
		expect(await verifyAccount(proof, {chain: counted, cache, atBlock: B})).toEqual({
			ok: true,
			via: 'contract',
			block: B,
		});
		expect(counts).toEqual({getCode: 1, call: 1, blockNumber: 0});
		expect(cache.entries.size).toBeLessThanOrEqual(3);
	});

	it('a caller mutating a verdict does not change the cached one; a refusal at a block is not kept past its TTL', async () => {
		let now = 0;
		const cache = createVerificationCache({now: () => now});
		const owners = [newOwner()];
		const safe = await deploySafe(owners, 1, 54n);
		const {keySet, message} = publication();
		const proof = {
			address: safe,
			appOrigin: APP,
			keySet,
			ownershipSignature: await safeSignature(safe, message, owners),
		};
		const B = chain.latest;
		const first = await verifyAccount(proof, {chain: chain.reader(), cache, atBlock: B});
		Object.assign(first, {ok: false, reason: 'not-authorized'});
		expect(await verifyAccount(proof, {chain: chain.reader(), cache, atBlock: B})).toEqual({
			ok: true,
			via: 'contract',
			block: B,
		});
		// too little gas for the Safe to answer: a refusal, kept only negativeTtlMs
		const starved = 'https://starved.example';
		const starvedProof = {
			...proof,
			appOrigin: starved,
			ownershipSignature: await safeSignature(safe, originPublicKeyPublicationMessage(starved, keySet), owners),
		};
		expect(await verifyAccount(starvedProof, {chain: chain.reader(), cache, atBlock: B, gas: 40_000n})).toEqual({
			ok: false,
			reason: 'not-authorized',
			account: 'contract',
			block: B,
		});
		now = 6_000;
		expect(await verifyAccount(starvedProof, {chain: chain.reader(), cache, atBlock: B})).toEqual({
			ok: true,
			via: 'contract',
			block: B,
		});
	});

	it('keys by chain: a verdict on one chain is not reused for another', async () => {
		const cache = createVerificationCache();
		const owners = [newOwner()];
		const safe = await deploySafe(owners, 1, 52n);
		const {keySet, message} = publication();
		const proof = {
			address: safe,
			appOrigin: APP,
			keySet,
			ownershipSignature: await safeSignature(safe, message, owners),
		};
		expect(await verifyAccount(proof, {chain: {...chain.reader(), chainId: 1}, cache})).toEqual(CODE_OK);
		const otherChain: ChainReader = {chainId: 2, getCode: async () => '0x60', call: async () => '0x00'};
		expect(await verifyAccount(proof, {chain: otherChain, cache})).toEqual({
			ok: false,
			reason: 'not-authorized',
			account: 'contract',
		});
	});

	it('verifyRequest checks the request signature every time, the ownership proof once', async () => {
		const cache = createVerificationCache();
		const {counts, counted} = counting(chain.reader());
		const owners = [newOwner()];
		const safe = await deploySafe(owners, 1, 53n);
		const keySet = deriveKeySet(generatePrivateKey());
		const message = originPublicKeyPublicationMessage(APP, keySet);
		const ownershipSignature = await safeSignature(safe, message, owners);
		const request = {serverOrigin: 'https://push.example', method: 'POST', path: '/api/register', body: '{}'};
		const now = 1_800_000_000_000;
		const claim = {appOrigin: APP, address: safe, keySet, ownershipSignature};
		const signature = await signRequest({...request, timestamp: now}, keySet.signing.privateKey);
		expect(await verifyRequest({...request, ...claim, signature}, {now, chain: counted, cache})).toMatchObject({
			ok: true,
		});
		expect(await verifyRequest({...request, ...claim, signature}, {now, chain: counted, cache})).toMatchObject({
			ok: true,
		});
		expect(counts.call).toBe(1);
		// a request for another body, with the cached proof: refused by its own signature
		expect(
			await verifyRequest({...request, body: '{"x":1}', ...claim, signature}, {now, chain: counted, cache}),
		).toEqual({ok: false, reason: 'not-authorized'});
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
		).toEqual(REFUSED_AS_EOA);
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
