// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Never deployed: its creation code is the `data` of an `eth_call` with no `to`, and what the
/// constructor returns (one byte) is the call's result. It asks a contract account whether it signed
/// `hash` (ERC-1271), the account's code alone deciding, and never reverts on the account's answer,
/// so a failed `eth_call` means the RPC failed (or the call's gas limit was too low to ask at all),
/// never "not signed".
///
/// Returns 0x01 when `account.isValidSignature(hash, signature)` returns exactly the magic value
/// 0x1626ba7e (the first 32 bytes of its return data, as OpenZeppelin's SignatureChecker reads it),
/// 0x00 otherwise (a revert, any other answer, no code).
///
/// `factory` and `factoryCalldata` are an ERC-6492 wrapper's, or zero and empty: when the account
/// has no code, or its code does not accept the signature, the factory call runs first (deploying the
/// account, or preparing it) and the account is asked again. Its effects vanish with the `eth_call`.
contract AccountSignatureCheck {
	/// Gas kept back from each call, for what follows it (the code-size checks, returning the answer):
	/// an account or a factory that burns all it is given cannot make this frame fail.
	uint256 private constant RESERVE = 10_000;

	constructor(
		address account,
		bytes32 hash,
		bytes memory signature,
		address factory,
		bytes memory factoryCalldata
	) {
		bytes memory data = abi.encodeWithSelector(bytes4(0x1626ba7e), hash, signature);
		bool valid = account.code.length > 0 && isValid(account, data);
		if (!valid && factory != address(0)) {
			bool prepared;
			uint256 available = forwardable();
			assembly ("memory-safe") {
				// No return data is copied: a huge one cannot exhaust this frame's gas.
				prepared := call(available, factory, 0, add(factoryCalldata, 32), mload(factoryCalldata), 0, 0)
			}
			valid = prepared && account.code.length > 0 && isValid(account, data);
		}
		assembly ("memory-safe") {
			mstore(0, valid)
			return(31, 1)
		}
	}

	function forwardable() private view returns (uint256) {
		uint256 left = gasleft();
		return left > RESERVE ? left - RESERVE : 0;
	}

	function isValid(address account, bytes memory data) private view returns (bool result) {
		uint256 available = forwardable();
		assembly ("memory-safe") {
			// Only the first 32 bytes of return data are copied, for the same reason.
			mstore(0, 0)
			let ok := staticcall(available, account, add(data, 32), mload(data), 0, 32)
			result := and(ok, and(gt(returndatasize(), 31), eq(mload(0), shl(224, 0x1626ba7e))))
		}
	}
}
