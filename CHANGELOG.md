# Changelog

## 0.3.3

- **RPC URLs never reach logs past their origin**: `jsonRpcChainReader` and `parseIdentityChains` refuse an RPC URL that does not parse, is not http(s), or carries credentials (`user:password@`; pass them as `headers`), without echoing it. Every error `jsonRpcChainReader` rejects with or passes to `onError` is a fresh one naming the RPC by its origin only (`fetch`'s own errors can carry the full URL, with a key in its path or query), with no `cause`.

## 0.3.2

- **`jsonRpcChainReader({timeoutMs})`**: each JSON-RPC exchange is given up after `timeoutMs` (default `DEFAULT_RPC_TIMEOUT_MS`, 10 s): the request is aborted (`fetch` gets a `signal`) and the read rejects, so the check is `unavailable` instead of hanging on a stuck RPC for minutes. A contract check can make three exchanges in a row (`eth_getCode`, `eth_blockNumber`, `eth_call`). New export: `DEFAULT_RPC_TIMEOUT_MS`.

## 0.3.1

- **Fix**: a refused ERC-6492 signature reported `account: 'contract'` even for an address with no code (a wallet, or nothing deployed), since the 6492 path asks no `getCode` first. Such a refusal now reads the code at the check's block: `account: 'contract'` only when the address has code there, the new `account: 'counterfactual'` otherwise (absent when that read fails). A consumer that reads `'contract'` as "this account's code refused it" (missiv's "revoked since") no longer mistakes a wallet for a contract account. Found by pq/missiv.

## 0.3.0

Additive: with no new option, every check behaves as in 0.2. No wire change: the publication message and the request envelope are untouched, so every proof and request signature made with 0.2 still verifies.

- **`verifyAccount(proof, {chain?, policy?, gas?, atBlock?, cache?})`**: an ownership proof against a claimed address, the one call every service should make instead of `recoverAccount` and a comparison. Without `chain`, `ecrecover` as before. With the app domain's identity chain (a `ChainReader`: `getCode(address, block?)`, `call({to?, data, gas?, block?})`, an optional `blockNumber()` and an optional `chainId`, over any client; no RPC dependency): an ERC-6492 wrapper is unwrapped first (counterfactual accounts, the factory call simulated in the `eth_call`); then no code means `ecrecover`, code means ERC-1271 `isValidSignature(EIP-191 digest, signature)` returning exactly `0x1626ba7e`, with no `ecrecover` fallback. Verdicts: `{ok: true, via: 'ecdsa' | 'contract'}`, or `malformed`, `not-authorized`, and the new `unavailable` (the RPC failed; not to be answered as forbidden). `policy: 'ecdsa-rejected'` refuses accounts without code (the post-quantum transition); it needs a `chain`. The contract checks run as the creation code of `contracts/AccountSignatureCheck.sol`, in one `eth_call` with no `to`, with a gas limit (`DEFAULT_VERIFICATION_GAS`, 30 M, unless `gas` says otherwise). The identity chain must run creation calls in `eth_call`, and a contract account's signature (with its 6492 factory call) can be up to about 47 KB (EIP-3860), a longer one being `malformed`.
- **Blocks**: a contract check reads the reader's `blockNumber()` and runs at that block, reported as `block` in the verdict; `atBlock` runs every read at a given block ("was it valid then?", `unavailable` where the node pruned that state). A refusal with a chain says which check refused: `account: 'eoa' | 'contract'`.
- **`createVerificationCache(...)`**, the `cache` option: a bounded in-memory cache of the ownership half (getCode 5 min, accepted contract proofs 10 min, refusals 5 s, `unavailable` never, verdicts at an explicit block until evicted), the lifetimes documented as security parameters.
- **`jsonRpcChainReader({url, chainId, gas?, fetch?, headers?, onError?})`**: a `ChainReader` over plain `fetch` that checks `eth_chainId` once. **`parseIdentityChains(text)`**: the services' `IDENTITY_CHAINS` format, `<domain>=<chainId>@<rpcUrl>` entries, to a map keyed by app origin.
- **`verifyRequest` re-checks the time window after the ownership proof** (a chain read can take a while), answering `expired` if the request is no longer fresh; `now` may be a clock (`() => number`). A replay store keeps accepted signatures until timestamp plus the window measured at the end of verification.
- **`verifyRequest`** takes the same `chain`, `policy`, `gas`, `atBlock` and `cache` options and checks the ownership proof with `verifyAccount`. Its success now carries `via` (and `block`), a refusal the verdict's `account` and `block`, and with a `chain` it can answer `unavailable` (a new member of the `reason` union).
- **`deriveKeySet(originEntropy)`**: the parameter is the origin entropy (with `@etherplay/connect`, the one `deriveOriginKeys` derives), not an origin private key. Docs and the error message only: any 32 bytes, as before.
- New exports: `verifyAccount`, `DEFAULT_VERIFICATION_GAS`, `createVerificationCache`, `jsonRpcChainReader`, `parseIdentityChains`, the types `ChainReader`, `VerificationPolicy`, `VerificationOptions`, `VerifiedAccount`, `VerificationCache`, `IdentityChainConfig`. `recoverAccount` is unchanged.

Upgrade the services (missiv, push-notification-server, etherfold's trigger service) to `verifyAccount` with their identity-chain RPC, caching and the `unavailable` path; without that config they behave as today.

## 0.2.0

**Breaking**: a new publication message and a new request envelope, replacing the secp256k1 ones; neither is accepted beside the other. Every proof and every request signature made with 0.1 stops verifying, so every connected account signs the new publication once (a hosted account by signing in again). This is the one exception to the frozen-wire rule (`AGENTS.md`, `CONTEXT.md`), made because no production app depends on the old wire; the rule governs every change after it. The decision and its measurements are in missiv's `docs/adr/0004-messaging-keys-one-ciphertext-server-checked-signatures.md`.

- **The key set**: `deriveKeySet(originPrivateKey)` returns `{signing, encryption}`, an Ed25519 and an X25519 key pair, each HKDF-SHA256 of the origin private key under its own label. `keySetRef(keySet)` is the SHA-256 of the two tagged keys.
- **The publication message** names the key set instead of the secp256k1 delegate key: `originPublicKeyPublicationMessage(appOrigin, keySet)`, each key on its own line, algorithm-tagged (`ed25519:0x…`, `x25519:0x…`), with what it is for. `recoverAccount({appOrigin, keySet, ownershipSignature})` (still EIP-191: the only secp256k1 and keccak left).
- **The request envelope** is signed with Ed25519 over its raw bytes (no EIP-191): purpose line `delegated-identity ed25519 request v1`, the body by its SHA-256. The `SIGNATURE` header is `<timestamp ms>:<signing key hex>:<signature hex>`.
- **The verifiers**: `verifyRequest` takes `keySet` instead of recovering a key; `verifyRequestSignature` (the request against a registered key) and `parseRequestSignature` (the header's claimed key) replace `recoverRequestSigner`.
- **Removed**: `delegatePublicKey`, `recoverRequestSigner`, the `PublicKey` type.
- **Crypto**: WebCrypto Ed25519 / SHA-256 where available, `@noble/curves` / `@noble/hashes` otherwise, with the same JS pre-checks before every Ed25519 verify. `requestMessage` and `keySetRef` are now async. New dependency: `@noble/curves`.
- **The `delegated-identity/ed25519` subpath** exports that module's `ed25519Sign`, `ed25519Verify` (with the pre-checks), `ed25519PublicKey` and `sha256`, for consumers that sign their own payloads with the signing key (missiv's messages).

Upgrade in this order:

1. This package, `delegated-identity` 0.2.0.
2. `@etherplay/connect-core` 0.8.0 and `@etherplay/connect` 0.19.0, with the wallet-host popup deployed.
3. The services: missiv, push-notification-server, etherfold's trigger service.
4. The apps.

## 0.1.1

- No viem: EIP-191 hashing and recovery on `@noble`.

## 0.1.0

- A wallet-delegated key and its proofs.
