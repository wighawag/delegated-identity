# Idea: accept RPC URLs with credentials, sent as Basic auth

Status: proposed, not built. The human decided on 2026-12-03 not to support this for now (the provider tokens in use sit in the URL's path or query, which already work).

## Today (0.3.3)

`jsonRpcChainReader` and `parseIdentityChains` refuse an RPC URL that carries credentials (`https://user:password@host/...`), without echoing it. Such a URL never worked: WHATWG `fetch` (Node, browsers) refuses it ("Request cannot be constructed from a URL that includes credentials") and puts the full URL, password included, in that error, which `onError` would have passed to the logs. Refusing at construction turns that into an early, safe failure. Tokens in the path or query (Alchemy, Infura style) work, and every reported error names the RPC by its origin only.

## The idea

Accept such a URL: take the credentials out of it, send the request to the clean URL, and add `Authorization: Basic base64(decodeURIComponent(user) + ':' + decodeURIComponent(password))` (UTF-8 bytes, since `btoa` takes Latin-1 only) on every request. Credentials in the URL together with an explicit `Authorization` header throw as ambiguous. Error scrubbing also removes the user, the password (encoded and decoded) and the header value. `parseIdentityChains` accepts them.

Worth building when a provider we use needs Basic auth. Until then a service can pass `headers: {authorization: 'Basic …'}` itself.

## Implementation, already written

The implementation and its tests were written (branch `rpc-url-basic-auth`, commit 2073d48, never pushed), as [a patch against main 3ffd548](rpc-url-basic-auth/basic-auth.patch). It covers `src/json-rpc.ts`, the tests and the README; a release would also need a version bump and a CHANGELOG entry.
