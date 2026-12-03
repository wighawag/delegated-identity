# delegated-identity

A wallet authorizes a KEY SET for an app's origin once, and the key set's signing key then signs each request. A service checks both proofs and learns which account a request speaks for, with no wallet prompt per request.

- **The key set**: an Ed25519 signing key and an X25519 encryption key, derived from the account's origin entropy, 32 secret bytes per app origin (`deriveKeySet`; with `@etherplay/connect`, the origin entropy `deriveOriginKeys` derives, never the origin signer's private key). Each is HKDF-SHA256 of the origin entropy under its own label (`delegated-identity ed25519 signing key`, `delegated-identity x25519 encryption key`), so every device of the account derives the same set and neither key is converted from the other. `keySetRef` names a key set: the SHA-256 of its two tagged keys.
- **The ownership proof**: the account's EIP-191 signature over the publication message (for an account whose authority is code, a signature its ERC-1271 `isValidSignature` accepts over the same digest) (`originPublicKeyPublicationMessage(appOrigin, keySet)`), which names the app origin and both keys, algorithm-tagged, with what each is for:

  ```
  Origin: https://game.example

  IMPORTANT: Only sign on trusted websites.

  This authorizes the following keys for your account:

  Signing key, to act for your account in this app:
  ed25519:0x<signing key>

  Encryption key, for others to send you encrypted messages:
  x25519:0x<encryption key>
  ```

- **The request signature**: the signing key's Ed25519 signature over the raw bytes of an envelope (no EIP-191: an Ed25519 key never signs a transaction), sent in the `SIGNATURE` header as `<timestamp ms>:<signing key hex>:<signature hex>`:

  ```
  delegated-identity ed25519 request v1
  origin: <the server's origin>
  route: <METHOD> <path>
  timestamp: <ms>
  body: sha256:0x<SHA-256 of the raw body>
  ```

  Ed25519 has no key recovery, so the header names its key; that key is a claim, which the verifiers check. A signature for one server, route or body verifies for no other, and one more than 60 s from the server's clock is refused. The package keeps no replay store: a server that must refuse a replay within the window keeps the signatures it accepted, until the request's timestamp plus the window, measured at the END of verification (a chain read can take a while; keeping them for twice the window is a safe rule). `verifyRequest` checks the window again after the ownership proof, so a request it accepts is fresh when it returns.

## Use

In the app:

```ts
import {
	deriveKeySet,
	originPublicKeyPublicationMessage,
	signRequest,
	REQUEST_SIGNATURE_HEADER,
} from 'delegated-identity';

const keySet = deriveKeySet(originEntropy); // 32 secret bytes for this account in this app origin

// once per key set and app origin, by the wallet
const ownershipSignature = await wallet.signMessage({
	message: originPublicKeyPublicationMessage(location.origin, keySet),
});

// on every request, by the signing key
const url = new URL('https://push.example/api/register');
const body = JSON.stringify({
	address,
	appOrigin: location.origin,
	keySet: {signing: {publicKey: keySet.signing.publicKey}, encryption: {publicKey: keySet.encryption.publicKey}},
	ownershipSignature,
	// ...
});
await fetch(url, {
	method: 'POST',
	headers: {
		[REQUEST_SIGNATURE_HEADER]: await signRequest(
			{serverOrigin: url.origin, method: 'POST', path: url.pathname, body},
			keySet.signing.privateKey,
		),
	},
	body,
});
```

On a stateless server, both proofs on every request:

```ts
import {verifyRequest} from 'delegated-identity';

const verified = await verifyRequest({
	serverOrigin: 'https://push.example', // this server's public origin
	method,
	path,
	body, // the request as received, the body raw
	signature: headers.SIGNATURE,
	appOrigin: claim.appOrigin, // the origin the wallet signed, passed as it is
	address: claim.address,
	keySet: claim.keySet,
	ownershipSignature: claim.ownershipSignature,
});
// {ok: true, address, publicKey, timestamp, via} | {ok: false, reason: 'malformed' | 'expired' | 'not-authorized' | 'unavailable'}
```

On a server that keeps a key directory, the ownership proof once at registration (`verifyAccount({address, appOrigin, keySet, ownershipSignature}, {chain})`, against the claimed address), then only the request signature: `parseRequestSignature(header)` names the claimed key (to look its account up) and `verifyRequestSignature({...request, signature, publicKey})` checks the request against the registered key, with the same refusals.

## Accounts whose authority is code (ERC-1271, ERC-6492)

A Safe, a 4337 or 7702 account, a frame-transaction or a post-quantum account cannot be checked with `ecrecover`: only its code can say whether it signed, on a chain. `verifyAccount` and `verifyRequest` take the app domain's **identity chain** as a `ChainReader`. The package takes no RPC dependency: `jsonRpcChainReader` is one over plain `fetch`, and any client fits.

```ts
import {createVerificationCache, jsonRpcChainReader, parseIdentityChains, verifyAccount} from 'delegated-identity';

// once per process: IDENTITY_CHAINS="game.example=8453@https://base.rpc.example/KEY, other.example=1@https://…"
const chains = new Map(
	[...parseIdentityChains(process.env.IDENTITY_CHAINS)].map(([origin, {chainId, url}]) => [
		origin,
		jsonRpcChainReader({url, chainId, onError: (error) => console.error(error)}),
	]),
);
const cache = createVerificationCache(); // lifetimes are security parameters: see below

// per proof
const verdict = await verifyAccount(
	{address, appOrigin, keySet, ownershipSignature},
	{chain: chains.get(appOrigin), cache}, // no chain for this origin: EOAs only, as before
);
// {ok: true, via: 'ecdsa'} | {ok: true, via: 'contract', block?}
// | {ok: false, reason: 'not-authorized', account?: 'eoa' | 'contract' | 'counterfactual', block?}
// | {ok: false, reason: 'malformed' | 'unavailable'}
```

Over viem instead:

```ts
const chain: ChainReader = {
	getCode: (address, block) => client.getCode({address, blockNumber: block}),
	call: ({block, ...request}) => client.call({...request, blockNumber: block}),
	blockNumber: () => client.getBlockNumber({cacheTime: 0}),
	chainId: client.chain.id,
};
```

The chain is the verifier's configuration, one per app domain, never named in the signed message nor taken from the request. With it, in this order:

1. A signature ending in the ERC-6492 suffix (an account not deployed yet) is unwrapped and checked by the account's code after its factory call, simulated in the `eth_call`, whatever `getCode` says.
2. `getCode(address)`. No code: an EOA, and `ecrecover` must yield `address`.
3. Code: the account decides, alone. `isValidSignature(EIP-191 digest of the publication message, signature)` must return exactly `0x1626ba7e`; there is no `ecrecover` fallback, so an account that moved to code cannot be spoken for by its old key.

A contract check reads the reader's `blockNumber()` first, runs at that block and reports it (`block`), so a service can record "verified at block B". `atBlock: B` runs every read at B instead ("was this proof valid at B?", for a reader of old messages); the node must still serve that state (an archive node for old blocks), `unavailable` otherwise. A refusal says which check refused: `'eoa'` (no code, `ecrecover`), `'contract'` (the account's code, which it has at `block`) or `'counterfactual'` (an ERC-6492 claim for an address with no code at `block`: not deployed, or a wallet). Only `'contract'` means "this account's code no longer accepts this key"; the others mean "never this account's".

The ERC-1271 and ERC-6492 checks run in one `eth_call` with no `to`, whose data is the creation code of [`contracts/AccountSignatureCheck.sol`](contracts/AccountSignatureCheck.sol) (never deployed; compiled by `pnpm build:contract`, and the tests check the bytes are that source's). It never reverts on the account's answer, so a reader needs no revert handling: a failing `call`, `getCode` or `blockNumber` always means the RPC failed, and the verdict is `unavailable`, which a service must answer as unavailable (503), never as forbidden. The call carries a gas limit (`gas`, default `DEFAULT_VERIFICATION_GAS`, 30 M; `jsonRpcChainReader({gas})` overrides it), since a post-quantum signature check can cost millions; the RPC must allow it in `eth_call`. The identity chain's nodes must run creation calls in `eth_call` (every EVM chain does). One creation call carries at most 49,152 bytes (EIP-3860), so a contract account's signature, with its ERC-6492 factory call, can be up to about 47 KB; a longer one is `malformed`.

`jsonRpcChainReader({url, chainId, gas?, fetch?, headers?, onError?, timeoutMs?})` gives up on each JSON-RPC exchange after `timeoutMs` (10 s by default), aborting it, so a stuck RPC answers `unavailable` instead of holding a request for minutes; a contract check can make three exchanges in a row, so a service's own request timeout should allow for them. It asks `eth_chainId` once before its first read: on another chain, every check through that reader is `unavailable` (an EOA's included: it starts with `getCode`) and `onError` says why. Errors name the RPC by its origin only, never its path or query (which often carry a key); a URL with credentials (`user:password@`) is refused, so pass those as `headers`. `parseIdentityChains` reads the services' shared `IDENTITY_CHAINS` format: `<domain>=<chainId>@<rpcUrl>` entries separated by commas or newlines, the chain id mandatory, at most one chain per domain, keyed by the app origin the domain names (written as an origin is: lowercase, no path, no default port; RPC URLs cannot contain commas nor credentials); it throws on anything malformed.

**Cost of a refusal**: on a domain with an identity chain, anyone can make a key set, sign a request with it, and claim any address with code with a random ownership signature. Each costs the service an `eth_blockNumber` and an `eth_call` (up to the gas limit), and refusals are cached per signature, so they do not help. Rate-limit unauthenticated requests (per IP, per claimed address) before verifying, or a spammer can spend the RPC quota and turn the domain's checks into `unavailable`.

**Choosing the RPC**: a check at the latest block reads `blockNumber()`, then calls at that number. Behind a load balancer whose nodes lag each other, the call can land on a node that has not seen that block yet and answer "header not found", a spurious `unavailable`. Pick an RPC with sticky or consistent backends.

`policy: 'ecdsa-rejected'` (default `'ecdsa-accepted'`) refuses accounts without code: it is the verifier's half of the post-quantum transition, once the protocol deactivates ECDSA. Without `chain`, behaviour is that of 0.2: `ecrecover` against the claimed address, so a contract account is `not-authorized` (or `malformed`, for a signature that is not 64 or 65 bytes).

**Caching**: `createVerificationCache({codeTtlMs, positiveTtlMs, negativeTtlMs, maxEntries})` is a bounded in-memory cache (least recently used out) of the ownership half only: `verifyRequest` still checks each request's own signature every time. Its lifetimes are security parameters:

- `positiveTtlMs`, 10 min by default: a contract account's accepted proof is reused this long. It is the off-chain revocation latency for contract accounts: ERC-1271 answers against current state, so after a Safe removes the owners who signed, or an account rotates its key, the old proof keeps verifying for up to this long.
- `codeTtlMs`, 5 min: whether an address has code. It bounds how late a move to code (a 7702 delegation, a deployment) is noticed, during which the old ECDSA key is still accepted.
- `negativeTtlMs`, 5 s: a refusal, kept short so a newly deployed or approved account is not locked out.
- `unavailable` is never cached. An acceptance at an explicit `atBlock` never changes and is kept until evicted, so pass a finalized block (a reorg can change an unfinalized one); a refusal there keeps `negativeTtlMs`, since it can come from too low a gas limit.

Keys name the chain (`chainId`, which a custom reader must have checked against its RPC as `jsonRpcChainReader` does, or the reader object), the address, the message (app origin and key set), the signature and the block, so one cache serves every identity chain of a service.

## Crypto

Ed25519 and SHA-256 run through WebCrypto where the runtime has them (Chrome 137+, Firefox 129+, Safari 17+, Node, Cloudflare Workers, Bun), and through `@noble/curves` / `@noble/hashes` otherwise (older browsers, and plain-http origins, which have no `crypto.subtle`). The derivation always runs in `@noble`, once at sign-in: WebCrypto cannot import a raw private seed. WebCrypto's Ed25519 rule cannot be configured and implementations differ on edge cases, so every verify first runs the same JS pre-checks (a canonical `S < L`, `A` and `R` canonical and not of small order): both paths accept the same signatures.

A consumer that signs its own payloads with the key set's signing key (missiv's messages) uses the same module through the `delegated-identity/ed25519` subpath, so it accepts exactly the signatures the request verifiers accept:

```ts
import {ed25519PublicKey, ed25519Sign, ed25519Verify, sha256} from 'delegated-identity/ed25519';

const signature = await ed25519Sign(payload, signingPrivateKeyBytes); // 64 bytes
const ok = await ed25519Verify(signature, payload, signingPublicKeyBytes); // pre-checks, then verify
```

## Dependencies

`@noble/curves`, `@noble/hashes` and `@noble/secp256k1` (EIP-191 recovery of the ownership proof, the only secp256k1 and keccak left). No RPC client: a service passes its own as a `ChainReader`. An app or a library depending on this package does not pull in viem (its tests use viem as a dev dependency to cross-check the EIP-191 and EIP-712 side, and run the Safe 1.4.1 contracts in `@ethereumjs/evm`, in process).

## License

MIT
