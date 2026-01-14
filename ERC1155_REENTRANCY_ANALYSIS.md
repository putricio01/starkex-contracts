# ERC1155 Reentrancy Vulnerability Analysis Report
## StarkEx Contracts - Deep Security Investigation

**Date:** 2026-01-14
**Scope:** `transferInNft`/`transferInSft` flow for ERC1155/ERC721 deposits
**Version:** StarkEx v4.5.1

---

## Executive Summary

This report analyzes the reentrancy attack surface exposed during ERC1155/ERC721 deposits in the StarkEx system. The key finding is that **state updates occur BEFORE external token transfer calls**, violating the Checks-Effects-Interactions (CEI) pattern. While the vulnerability's exploitability depends on the token contract being attacker-controlled or compromised, the architectural pattern presents significant risk.

**Risk Assessment:**
- **With Malicious Token**: CRITICAL - Double-credit without backing tokens possible
- **With Legitimate Tokens**: LOW - Callback is to StarkExchange (controlled implementation)
- **Architectural Concern**: HIGH - No ReentrancyGuard modifier exists anywhere in the codebase

---

## 1. State Changes Before External Call

### 1.1 `depositERC1155()` / `depositWithTokenId()` Flow

**File:** `scalable-dex/contracts/src/interactions/Deposits.sol:174-209`

```solidity
function depositWithTokenId(...) public notFrozen {
    uint256 assetId = calculateAssetIdWithTokenId(assetType, tokenId);

    // [1] STATE UPDATE - BEFORE EXTERNAL CALL
    uint256 newVaultBalance = depositStateUpdate(starkKey, assetId, vaultId, quantizedAmount);

    // [2] EXTERNAL CALL - REENTRANCY POINT
    transferInWithTokenId(assetType, tokenId, quantizedAmount);

    emit LogDepositWithTokenId(...);
}
```

**State Changes in `depositStateUpdate()` (lines 151-172):**
```solidity
function depositStateUpdate(...) private returns (uint256) {
    // [A] Increase pending deposit balance
    uint256 vaultBalance = pendingDeposits[starkKey][assetId][vaultId];
    vaultBalance += quantizedAmount;
    pendingDeposits[starkKey][assetId][vaultId] = vaultBalance;

    // [B] Clear any existing cancellation request (if owner depositing)
    if (isMsgSenderKeyOwner(starkKey) &&
        cancellationRequests[starkKey][assetId][vaultId] != 0) {
        delete cancellationRequests[starkKey][assetId][vaultId];
    }
    return vaultBalance;
}
```

**State Modified BEFORE `safeTransferFrom`:**
| Storage Slot | Change | Impact |
|--------------|--------|--------|
| `pendingDeposits[starkKey][assetId][vaultId]` | Increased by `quantizedAmount` | Credits user before token received |
| `cancellationRequests[starkKey][assetId][vaultId]` | Deleted (conditionally) | Resets deposit cancellation timer |

### 1.2 `depositERC1155ToVault()` Flow

**File:** `scalable-dex/contracts/src/starkex/components/VaultDepositWithdrawal.sol:118-139`

```solidity
function depositERC1155ToVault(...) external {
    uint256 assetId = calculateAssetIdWithTokenId(assetType, tokenId);

    // [1] STATE UPDATE - BEFORE EXTERNAL CALL
    updateVaultForDeposit(assetId, vaultId, quantizedAmount);

    // [2] EXTERNAL CALL - REENTRANCY POINT
    transferInWithTokenId(assetType, tokenId, quantizedAmount);

    emit LogDepositToVault(...);
}
```

**State Changes in `updateVaultForDeposit()` (lines 64-74):**
```solidity
function updateVaultForDeposit(...) private {
    applyDefaultLock(assetId, vaultId);  // Sets withdrawal lock
    vaultsBalances[msg.sender][assetId][vaultId] += quantizedAmount;
}
```

### 1.3 External Call Entry Point

**File:** `scalable-dex/contracts/src/components/TokenTransfers.sol:81-113`

```solidity
function transferInSft(...) private {
    uint256 exchangeBalanceBefore = token.balanceOf(address(this), tokenId);

    // EXTERNAL CALL - ERC1155 safeTransferFrom
    tokenAddress.safeTokenContractCall(
        abi.encodeWithSelector(
            token.safeTransferFrom.selector,
            msg.sender,      // from (depositor)
            address(this),   // to (StarkExchange)
            tokenId,
            amount,
            bytes("")
        )
    );

    // POST-CALL VALIDATION (happens AFTER callback)
    uint256 exchangeBalanceAfter = token.balanceOf(address(this), tokenId);
    require(exchangeBalanceAfter == exchangeBalanceBefore + amount, "INCORRECT_AMOUNT_TRANSFERRED");
}
```

---

## 2. Reentrant Flows Through MainDispatcher

### 2.1 Architecture Overview

StarkExchange uses a proxy pattern where all modules share storage via `MainDispatcher`:

```
StarkExchange (Proxy)
    ├── TokensAndRamping (index 2) - Deposits, Withdrawals, TokenRegister
    ├── StarkExState (index 3) - UpdateState, Escapes
    ├── ForcedActions (index 4) - FullWithdrawals, freezeRequest
    └── OnchainVaults (index 5) - VaultDepositWithdrawal
```

During reentrancy, ANY function on ANY module can be called through the proxy's `fallback()`:

```solidity
fallback() external payable {
    address subContractAddress = getSubContract(msg.sig);
    // ... delegatecall to subContract
}
```

### 2.2 Reachable Functions During Reentrancy

**From ERC1155 `safeTransferFrom` callback (if token is attacker-controlled):**

| Module | Function | Access Control | Storage Mutated |
|--------|----------|----------------|-----------------|
| Deposits | `depositCancel()` | `onlyKeyOwner(starkKey)` | `cancellationRequests` |
| Deposits | `depositERC1155()` | `notFrozen` | `pendingDeposits`, `cancellationRequests` |
| Deposits | `depositReclaim()` | `onlyKeyOwner + timer` | `pendingDeposits`, `cancellationRequests` |
| FullWithdrawals | `fullWithdrawalRequest()` | `onlyKeyOwner`, `notFrozen` | `forcedActionRequests` |
| FullWithdrawals | `freezeRequest()` | `notFrozen` + timer | `stateFrozen`, `unFreezeTime` |
| Withdrawals | `withdraw()` | none | `pendingWithdrawals` |
| VaultDeposit | `depositERC1155ToVault()` | none | `vaultsBalances`, `vaultLocks` |

**Note:** `onlyKeyOwner` modifier requires `ethKeys[starkKey] == msg.sender`, which is satisfied if the attacker contract registered the starkKey.

---

## 3. Attack Vector Analysis

### 3.1 CRITICAL: Double-Credit Exploit (Requires Malicious Token)

**Precondition:** Attacker-controlled ERC1155 token is registered (requires Token Admin approval or compromise)

**Attack Sequence:**

```
1. Attacker calls depositERC1155(starkKey, maliciousAssetType, tokenId, vaultId, X)
2. depositStateUpdate(): pendingDeposits[starkKey][assetId][vaultId] = X
3. transferInSft() calls safeTransferFrom() on malicious token
4. [REENTRANCY] Malicious token calls depositERC1155() again with same params
5.   depositStateUpdate(): pendingDeposits[starkKey][assetId][vaultId] = 2X
6.   transferInSft() calls safeTransferFrom() again
7.   Malicious token transfers X tokens to StarkExchange
8.   Balance check: X == 0 + X ✓
9.   Inner deposit completes
10. Control returns to outer safeTransferFrom
11. Malicious token does NOT transfer any more tokens
12. Balance check: X == 0 + X ✓ (sees same X tokens)
13. Outer deposit completes

RESULT: pendingDeposits = 2X, actual tokens held = X
        Attacker has X unbacked credit
```

**Exploit Mechanics:**
- Both balance checks use same cached `exchangeBalanceBefore = 0`
- Both see same `exchangeBalanceAfter = X`
- Both pass: `X == 0 + X`

**Impact:** Attacker can inflate their deposit balance without backing tokens, then:
- Wait for exchange to process deposit into off-chain vault
- Request withdrawal via normal flow
- Drain protocol of legitimate tokens

### 3.2 Timer Manipulation via Reentrancy

**Attack Sequence:**

```
1. Attacker has existing deposit with cancellation timer at T1 (near expiry)
2. Attacker calls depositERC1155() with malicious token
3. depositStateUpdate() DELETES cancellationRequests[...] (timer cleared)
4. [REENTRANCY] Malicious token calls depositCancel()
5.   cancellationRequests[...] = block.timestamp (T2 - new timer)
6. Deposit completes

RESULT: Timer reset from T1 to T2, delaying attacker's own reclaim
```

**Impact:** LOW - Only affects attacker's own reclaim ability, not exploitable for profit.

### 3.3 Forced Withdrawal + Freeze Trigger

**Attack Sequence:**

```
1. Attacker calls depositERC1155() with malicious token
2. [REENTRANCY] Malicious token calls fullWithdrawalRequest(ownerKey, vaultId)
3.   forcedActionRequests[actionHash] = block.timestamp
4. Deposit completes
5. If exchange doesn't service within FREEZE_GRACE_PERIOD (7 days)...
6. Attacker can call freezeRequest() to freeze exchange

RESULT: Exchange frozen, triggering escape mode
```

**Impact:** MEDIUM - Attacker can initiate forced withdrawal timer during deposit. Not directly profitable but can grief protocol.

### 3.4 Vault Balance Double-Credit

Same as 3.1 but targeting `depositERC1155ToVault()`:

```
1. Attacker calls depositERC1155ToVault(maliciousAssetType, tokenId, vaultId, X)
2. updateVaultForDeposit(): vaultsBalances[attacker][assetId][vaultId] = X
3. [REENTRANCY] Same attack pattern
4. RESULT: vaultsBalances = 2X, actual tokens = X
```

**Impact:** CRITICAL (same as 3.1) - Unbacked onchain vault balance.

---

## 4. Cross-Function State Inconsistencies

### 4.1 pendingDeposits vs Actual Token Balance

**During Reentrancy Window:**
- `pendingDeposits[starkKey][assetId][vaultId]` shows increased balance
- Actual `token.balanceOf(StarkExchange, tokenId)` may be unchanged

**Potential Issues:**
- Other deposits to same vault could succeed with inflated starting balance
- Exchange could see deposit as valid before tokens arrive

### 4.2 cancellationRequests Timing

**During Reentrancy Window:**
- Timer may be deleted by `depositStateUpdate`
- Can be re-set by reentrant `depositCancel` call
- Creates ambiguous state: deposit in progress + cancel timer active

### 4.3 forcedActionRequests + pendingDeposits

**During Reentrancy Window:**
- Attacker can have both pending deposit AND forced withdrawal request
- Forces exchange to handle both in same proof
- May create edge cases in state machine

---

## 5. Comparison with Similar Exploits

### 5.1 GMX AVAX Exploit (2022)

**Pattern:** State updated before external call, reentrancy via callback
**Similarity:** GMX updated position state before transferring tokens
**Key Difference:** GMX had no balance check; StarkEx has post-transfer validation

### 5.2 Nomad Bridge (2022)

**Pattern:** Temporary state inconsistency allowed message replay
**Similarity:** Message hashes could be replayed due to initialization bug
**Key Difference:** StarkEx's fact registration is separate from deposit flow

### 5.3 Reentrancy in Compound cETH

**Pattern:** Mint state updated before ETH transfer
**Similarity:** Similar state-before-interaction pattern
**Key Difference:** Compound didn't have token balance validation

**StarkEx's Mitigation:** The post-transfer balance check (`exchangeBalanceAfter == exchangeBalanceBefore + amount`) catches SOME reentrancy, but NOT when:
- Malicious token transfers correct amount during nested call
- Outer call sees same balance (already transferred)

---

## 6. Mitigation Limitations

### 6.1 Balance Check Bypass

The balance check in `transferInSft`:
```solidity
require(exchangeBalanceAfter == exchangeBalanceBefore + amount, "INCORRECT_AMOUNT_TRANSFERRED");
```

**Does NOT protect against:**
- Single transfer satisfying multiple deposits (reentrancy)
- Attacker controlling when/how much is transferred

**Would protect against:**
- Token not transferring at all
- Token transferring wrong amount (non-reentrant)

### 6.2 Missing ReentrancyGuard

**Observation:** No `nonReentrant` modifier or ReentrancyGuard contract exists in the codebase.

**Impact:** All state-mutating functions are reentrant-vulnerable if external calls precede them.

### 6.3 Token Admin Trust Assumption

Token registration requires `onlyTokensAdmin`:
```solidity
function registerToken(...) public virtual onlyTokensAdmin {
    // ...
}
```

**Trust Assumption:** Token Admins only register legitimate tokens
**Risk:** Compromised admin, social engineering, or legitimate token with hooks

---

## 7. Summary of Findings

### 7.1 Exploitable Vectors

| Vector | Severity | Precondition | Impact |
|--------|----------|--------------|--------|
| Double-credit (Deposits) | CRITICAL | Malicious token registered | Unbacked deposit credits |
| Double-credit (Vaults) | CRITICAL | Malicious token registered | Unbacked vault balance |
| Forced withdrawal trigger | MEDIUM | Malicious token registered | Griefing, potential freeze |

### 7.2 Non-Exploitable (With Legitimate Tokens)

| Vector | Why Not Exploitable |
|--------|---------------------|
| Deposit reentrancy | Callback is to StarkExchange (returns selector) |
| Withdrawal reentrancy | State cleared before transfer (correct CEI) |
| Timer manipulation | Only affects attacker's own reclaim |

### 7.3 Architectural Concerns

1. **No ReentrancyGuard** - All functions potentially vulnerable
2. **CEI Violation** - State updated before external calls in deposits
3. **Shared Storage** - All modules share storage, amplifying reentrancy impact
4. **Token Trust** - System relies on Token Admin discretion

---

## 8. Weaponization Potential

### 8.1 Fund Theft (CRITICAL - If Malicious Token)

```
Attacker gains X unbacked credits → Exchange processes to off-chain vault
→ Attacker withdraws via proof → Drains X legitimate tokens
```

### 8.2 Protocol Freeze (MEDIUM - If Malicious Token)

```
Attacker triggers fullWithdrawalRequest during deposit
→ Exchange fails to service in 7 days
→ Anyone calls freezeRequest → Protocol frozen
→ Users must escape (complex, requires Merkle proofs)
```

### 8.3 Censorship Resistance Bypass (LOW)

```
Attacker manipulates timer → Delays own reclaim
→ Could be used to artificially extend "pending" state
→ Prevents exchange from clearing deposit cleanly
```

---

## 9. Conclusion

The ERC1155 deposit flow in StarkEx exhibits a **classic state-before-interaction vulnerability**. While the post-transfer balance check provides some protection, it can be bypassed through carefully crafted reentrancy when the token contract is attacker-controlled.

**Key Findings:**
1. **State changes before external call** - `pendingDeposits` and `cancellationRequests` updated before `safeTransferFrom`
2. **No reentrancy protection** - Missing ReentrancyGuard throughout codebase
3. **Exploitability depends on token trust** - Only exploitable if malicious token is registered
4. **Withdrawal flow is safe** - Correctly implements CEI pattern

**Risk Level:**
- **Protocol Risk:** HIGH (architectural vulnerability)
- **Practical Risk:** MEDIUM (requires token admin compromise or malicious token approval)

This analysis should inform decisions about adding reentrancy guards, reviewing token registration processes, and potentially implementing a CEI-compliant deposit flow.

---

*Report generated for security review purposes. No fixes implemented.*
