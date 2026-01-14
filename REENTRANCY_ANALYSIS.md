# StarkEx Reentrancy Analysis Report

## Executive Summary

This report provides an exhaustive reentrancy analysis of the StarkEx system's proxy-based architecture. The system uses `MainDispatcher` to delegate calls to multiple subcontracts (`StarkExState`, `TokensAndRamping`, `OnchainVaults`, `ForcedActions`, `OrderRegistry`) that share storage. This analysis identifies both classic reentrancy vulnerabilities and exotic cross-contract state desynchronization patterns.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [External Call Points Analysis](#2-external-call-points-analysis)
3. [Function-by-Function Analysis](#3-function-by-function-analysis)
4. [Cross-Contract State Dependencies](#4-cross-contract-state-dependencies)
5. [Identified Vulnerabilities](#5-identified-vulnerabilities)
6. [Reentrancy Checklist](#6-reentrancy-checklist)
7. [Recommendations](#7-recommendations)

---

## 1. Architecture Overview

### 1.1 Proxy Pattern
The `MainDispatcherBase` (`src/interfaces/MainDispatcherBase.sol:20-46`) uses a `fallback()` function with `delegatecall` to route calls to subcontracts:

```solidity
let result := delegatecall(gas(), subContractAddress, 0, calldatasize(), 0, 0)
```

**Implication**: All subcontracts share the same storage context. State changes in one subcontract are immediately visible to others. A reentrancy attack can invoke *any* subcontract function, not just the one being called.

### 1.2 Shared Storage Layout

**MainStorage** (`src/components/MainStorage.sol:11-121`):
- `pendingDeposits[starkKey][assetId][vaultId]` - Deposits awaiting L2 inclusion
- `cancellationRequests[starkKey][assetId][vaultId]` - Deposit cancellation timestamps
- `pendingWithdrawals[ownerKey][assetId]` - Withdrawals available to claim
- `escapesUsed[vaultId]` - Per-vault escape flag
- `forcedActionRequests[actionHash]` - Full withdrawal request timestamps
- `stateFrozen` - Global freeze flag

**StarkExStorage** (`src/starkex/components/StarkExStorage.sol:12-36`):
- `vaultsBalances[ethKey][assetId][vaultId]` - On-chain vault balances
- `vaultsWithdrawalLocks[ethKey][assetId][vaultId]` - Withdrawal lock timestamps

---

## 2. External Call Points Analysis

### 2.1 TokenTransfers.sol - Primary External Call Source

| Function | Location | External Call Type | Reentrancy Vector |
|----------|----------|-------------------|-------------------|
| `transferIn()` | L21-47 | `IERC20.transferFrom()` via `safeTokenContractCall` | ERC20 with hooks (ERC777-compatible) |
| `transferInNft()` | L67-79 | `ERC721.safeTransferFrom()` | ERC721 `onERC721Received` callback |
| `transferInSft()` | L81-113 | `ERC1155.safeTransferFrom()` | ERC1155 `onERC1155Received` callback |
| `transferOut()` | L118-150 | `IERC20.transfer()` or `performEthTransfer()` | ERC20 hooks, ETH receive fallback |
| `transferOutNft()` | L173-191 | `ERC721.safeTransferFrom()` | ERC721 `onERC721Received` callback |
| `transferOutSft()` | L196-231 | `ERC1155.safeTransferFrom()` | ERC1155 `onERC1155Received` callback |
| `transferOutMint()` | L233-253 | `mintFor()` on mintable token | Arbitrary contract call |

### 2.2 Addresses.sol - Low-Level Call Wrapper

| Function | Location | External Call Type | Notes |
|----------|----------|-------------------|-------|
| `performEthTransfer()` | L22-26 | `recipient.call{value: amount}("")` | ETH transfer with empty calldata - triggers receive/fallback |
| `safeTokenContractCall()` | L33-42 | `tokenAddress.call(callData)` | Generic token call wrapper |

**Critical**: These functions do NOT use reentrancy guards. They rely on checks-effects-interactions pattern at the caller level.

---

## 3. Function-by-Function Analysis

### 3.1 TokensAndRamping Subcontract

#### 3.1.1 Deposits.sol Functions

##### `deposit()` (L238-269)
```
State Changes: pendingDeposits[starkKey][assetId][vaultId] += quantizedAmount
External Call: transferIn() -> ERC20.transferFrom() or ETH value
Pattern: EFFECTS-THEN-INTERACTIONS (SAFE)
```
**Analysis**: State is updated BEFORE `transferIn()` is called (L255-258). A reentrant call cannot double-credit because the balance is already incremented.

**However** - Subtle issue at L164-168:
```solidity
if (isMsgSenderKeyOwner(starkKey) && cancellationRequests[starkKey][assetId][vaultId] != 0) {
    delete cancellationRequests[starkKey][assetId][vaultId];
}
```
If a malicious ERC20 token reenters during `transferIn()`, it could:
1. First deposit to increment `pendingDeposits`
2. Reenter via token hook
3. Call `depositCancel()` to set a cancellation timer
4. Original transaction continues and deletes the cancellation

**Risk Level**: LOW - Requires attacker to control the token AND be the starkKey owner.

##### `depositWithTokenId()` (L174-209)
```
State Changes: pendingDeposits[starkKey][assetId][vaultId] += quantizedAmount
External Call: transferInWithTokenId() -> ERC721/ERC1155 safeTransferFrom
Pattern: EFFECTS-THEN-INTERACTIONS (SAFE for balance)
```
**Reentrancy Window**: L189 updates state, L197 makes external call.

**VULNERABILITY IDENTIFIED** (MEDIUM):
For ERC1155, `transferInSft()` (TokenTransfers.sol:81-113) performs balance verification AFTER the external call:
```solidity
// L92-104: Call safeTransferFrom (EXTERNAL CALL)
tokenAddress.safeTokenContractCall(...)
// L106-112: Verify balance change (POST-CALL CHECK)
uint256 exchangeBalanceAfter = token.balanceOf(address(this), tokenId);
```

An ERC1155 token with a malicious `onERC1155Received` hook could:
1. User deposits ERC1155 to vault A
2. During `safeTransferFrom`, hook triggers
3. Attacker reenters and calls `withdraw()` for a different asset
4. The post-transfer balance check passes, but system state is inconsistent

##### `depositCancel()` (L281-298)
```
State Changes: cancellationRequests[starkKey][assetId][vaultId] = block.timestamp
External Calls: NONE
Pattern: N/A (no external calls)
```
**Analysis**: Safe - no external calls. However, this sets a timer that can be exploited in combination with other reentrancy.

##### `depositReclaim()` (L321-347)
```
State Changes:
  - pendingDeposits[starkKey][assetId][vaultId] = 0 (L314)
  - cancellationRequests[starkKey][assetId][vaultId] = 0 (L315)
External Call: transferOut() -> ERC20.transfer() or ETH transfer
Pattern: INTERACTIONS-AFTER-EFFECTS (SAFE)
```
**Analysis**: State is cleared BEFORE external call at L334. Classic CEI pattern correctly applied.

##### `depositWithTokenIdReclaim()` (L349-383)
```
State Changes: Same as above, cleared before transfer
External Call: transferOutWithTokenId() -> ERC721/ERC1155 safeTransferFrom
Pattern: INTERACTIONS-AFTER-EFFECTS (SAFE)
```

#### 3.1.2 Withdrawals.sol Functions

##### `withdraw()` (L108-126) - **HIGH PRIORITY**
```
State Changes: pendingWithdrawals[ownerKey][assetId] = 0 (L115)
External Call: transferOut() (L118)
Pattern: EFFECTS-THEN-INTERACTIONS (SAFE)
```
**Analysis**: The pending withdrawal is set to 0 BEFORE the transfer. This correctly prevents double-withdrawal.

**BUT** - There's a cross-module issue:
```solidity
// L114-115
uint256 quantizedAmount = pendingWithdrawals[ownerKey][assetId];
pendingWithdrawals[ownerKey][assetId] = 0;
```
The amount is fetched and cleared atomically. However, if a malicious token reenters during `transferOut()`, it could:
1. Trigger an `escape()` call (via StarkExState subcontract)
2. `escape()` calls `allowWithdrawal()` which ADDS to `pendingWithdrawals`
3. Return from reentrancy
4. Original `withdraw()` completes, but new funds were added during the call

**Risk**: MEDIUM - Requires frozen state and valid escape proof, but could result in unexpected state.

##### `withdrawWithTokenId()` (L133-159)
```
State Changes: pendingWithdrawals[ownerKey][assetId] = 0 (L143)
External Call: transferOutWithTokenId() (L146)
Pattern: EFFECTS-THEN-INTERACTIONS (SAFE for direct reentrancy)
```

**VULNERABILITY IDENTIFIED** (MEDIUM-HIGH):
For ERC721, `transferOutNft()` (TokenTransfers.sol:173-191) calls `safeTransferFrom` which invokes `onERC721Received` on the recipient:

```solidity
// TokenTransfers.sol:183-190
tokenAddress.safeTokenContractCall(
    abi.encodeWithSignature(
        "safeTransferFrom(address,address,uint256)",
        address(this),
        recipient,
        tokenId
    )
);
```

The recipient address is `strictGetEthKey(ownerKey)` - the registered Ethereum address for the Stark key. If this address is a contract with a malicious `onERC721Received`:

Attack scenario:
1. Attacker registers a malicious contract as their ethKey
2. Attacker has a pending NFT withdrawal
3. Attacker calls `withdrawNft()`
4. During `safeTransferFrom`, `onERC721Received` is called on attacker's contract
5. Attacker reenters and calls `fullWithdrawalRequest()` for same vault
6. This sets up a forced action timer based on current state
7. If operator doesn't service within grace period, attacker can freeze exchange

**Impact**: Griefing attack to freeze exchange by manipulating forced action timing.

##### `withdrawAndMint()` (L174-195)
```
State Changes: pendingWithdrawals[ownerKey][assetId] = 0 (L185)
External Call: transferOutMint() -> mintFor() (L187)
Pattern: EFFECTS-THEN-INTERACTIONS (SAFE)
```
**Analysis**: `mintFor()` is an arbitrary call to a registered mintable token. The token contract could do anything, but the pending balance is already cleared.

### 3.2 OnchainVaults Subcontract

#### 3.2.1 VaultDepositWithdrawal.sol Functions

##### `depositEthToVault()` (L77-94)
```
State Changes:
  1. vaultsWithdrawalLocks update (via applyDefaultLock, L70)
  2. vaultsBalances[msg.sender][assetId][vaultId] += quantizedAmount (L72)
External Call: transferIn() - but for ETH, this just checks msg.value
Pattern: N/A for ETH (no external call)
```

##### `depositERC20ToVault()` (L96-116)
```
State Changes: Same as above - lock applied, balance incremented
External Call: transferIn() -> ERC20.transferFrom()
Pattern: EFFECTS-THEN-INTERACTIONS (SAFE)
```
**Analysis**: Vault balance and lock are updated BEFORE token transfer.

##### `depositERC1155ToVault()` (L118-139)
```
State Changes: Same pattern
External Call: transferInWithTokenId() -> ERC1155.safeTransferFrom()
Pattern: EFFECTS-THEN-INTERACTIONS (SAFE for direct balance manipulation)
```

**VULNERABILITY IDENTIFIED** (MEDIUM):
The withdrawal lock is applied via `applyDefaultLock()` (VaultLocks.sol:52-57):
```solidity
function applyDefaultLock(uint256 assetId, uint256 vaultId) internal override {
    uint256 currentLockRelease = getVaultWithdrawalLock(msg.sender, assetId, vaultId);
    if (currentLockRelease < block.timestamp + defaultVaultWithdrawalLock) {
        lockVault(assetId, vaultId, defaultVaultWithdrawalLock);
    }
}
```

A malicious ERC1155 could reenter during `safeTransferFrom` and call `lockVault()` with a longer lock time, then return. The original `applyDefaultLock` would then potentially skip the lock update because `currentLockRelease` was already extended.

**Impact**: Attacker could lock their own vault longer than intended, which isn't harmful. However, the state inconsistency could be leveraged in combination with other vulnerabilities.

##### `withdrawFromVault()` (L156-177) - **CRITICAL ANALYSIS**
```
State Changes:
  1. Lock check via isVaultLocked() (L148)
  2. vaultsBalances[msg.sender][assetId][vaultId] -= quantizedAmount (L153)
External Call: transferOut() (L167)
Pattern: EFFECTS-THEN-INTERACTIONS (SAFE)
```

**Analysis**: The balance is decremented BEFORE the external call. Direct double-withdrawal is prevented.

**Cross-Module Concern**:
During the `transferOut()` call, if the recipient's receive/fallback reenters and calls `UpdateState.updateState()` (via operator), the `updateOnchainVaults()` function (UpdateState.sol:423-466) could modify the same vault:

```solidity
// UpdateState.sol:459
vaultsBalances[ethAddress][assetId][vaultId] = uint256(newBalance);
```

**Risk**: LOW - Requires attacker to be operator AND coordinate exact timing. Operator is trusted role.

##### `withdrawErc1155FromVault()` (L179-200)
```
State Changes: vaultsBalances decremented before transfer
External Call: transferOutWithTokenId() -> ERC1155.safeTransferFrom()
Pattern: EFFECTS-THEN-INTERACTIONS (SAFE for direct attack)
```

### 3.3 ForcedActions Subcontract

#### 3.3.1 FullWithdrawals.sol Functions

##### `fullWithdrawalRequest()` (L40-53)
```
State Changes: forcedActionRequests[actionHash] = block.timestamp (via setFullWithdrawalRequest)
External Calls: NONE
Pattern: N/A
```
**Analysis**: No external calls. Safe from direct reentrancy.

**Timing Attack Surface**:
The `setActionHash()` function (ActionHash.sol:19-36) has rate limiting:
```solidity
if (premiumCost) {
    for (uint256 i = 0; i < 21129; i++) {} // ~1M gas burn
} else {
    require(forcedRequestsInBlock[block.number] < MAX_FORCED_ACTIONS_REQS_PER_BLOCK, ...);
    forcedRequestsInBlock[block.number] += 1;
}
```

Full withdrawals always use premium cost (burn gas loop), so no direct DOS vector here.

##### `freezeRequest()` (L55-64)
```
State Changes: stateFrozen = true, unFreezeTime = block.timestamp + UNFREEZE_DELAY
External Calls: NONE
Pattern: N/A
```
**Analysis**: No external calls. Safe from reentrancy.

**Cross-Module Impact**:
Once frozen, most deposit/withdrawal functions are blocked via `notFrozen` modifier, but:
- `withdraw()`, `withdrawWithTokenId()`, `withdrawNft()`, `withdrawAndMint()` - NO `notFrozen` modifier
- `depositCancel()`, `depositReclaim()`, `depositWithTokenIdReclaim()` - NO `notFrozen` modifier
- `escape()` - Requires `onlyFrozen`

This creates an attack window where a malicious actor could:
1. Trigger freeze via unserviced full withdrawal
2. While frozen, call `escape()` to add to `pendingWithdrawals`
3. Call `withdraw()` to extract funds

**Risk**: INTENDED BEHAVIOR - This is the escape hatch design.

### 3.4 StarkExState Subcontract

#### 3.4.1 Escapes.sol Functions

##### `escape()` (L41-69)
```
State Changes:
  1. escapesUsed[vaultId] = true (L51)
  2. escapesUsedCount += 1 (L52)
  3. pendingWithdrawals[ownerKey][assetId] += quantizedAmount (via allowWithdrawal)
External Call: escapeVerifier.isValid() - READ-ONLY staticcall implied
Pattern: EFFECTS-THEN-INTERACTIONS (for the staticcall)
```

**Analysis**: The `IFactRegistry.isValid()` call at L66:
```solidity
require(escapeVerifier.isValid(claimHash), "ESCAPE_LACKS_PROOF");
```

This is a view function call, but if `escapeVerifierAddress` points to a malicious contract, it could:
- Consume excessive gas (DOS)
- Return true incorrectly (requires compromised verifier)

**VULNERABILITY IDENTIFIED** (LOW):
The `escapesUsed[vaultId] = true` and `escapesUsedCount += 1` are set BEFORE `isValid()` check:
```solidity
// L51-52 - State changes
escapesUsed[vaultId] = true;
escapesUsedCount += 1;
// ...
// L66 - External call
require(escapeVerifier.isValid(claimHash), "ESCAPE_LACKS_PROOF");
```

If `isValid()` reverts, the transaction reverts, so state is rolled back. SAFE.

However, the pattern is unusual - typically checks should come before effects. This could lead to issues if the code is modified in the future.

#### 3.4.2 UpdateState.sol Functions

##### `updateState()` (L109-181) - **OPERATOR ONLY**
```
State Changes: Multiple - roots, sequence numbers, pending deposits/withdrawals, vault balances
External Calls:
  - verifyFact() -> fact registry calls (staticcall)
  - sendModifications() -> acceptDeposit/acceptWithdrawal
  - updateOnchainVaults() -> direct storage updates
Pattern: Complex multi-step
```

**Analysis**: This is an operator-only function with the `notFrozen` modifier. The operator is a trusted role, so reentrancy from this function is not a direct concern.

However, `updateOnchainVaults()` (L423-466) directly modifies `vaultsBalances`:
```solidity
// L459
vaultsBalances[ethAddress][assetId][vaultId] = uint256(newBalance);
```

If there's any way to trigger `updateState()` during another operation's reentrancy window, the vault balances could be manipulated.

**Risk**: LOW - Operator must initiate, timing extremely difficult.

### 3.5 OrderRegistry Subcontract

##### `registerLimitOrder()` (L70-114)
```
State Changes: verifiedFact[messageFact] = true (via registerFact)
External Calls: NONE
Pattern: N/A
```
**Analysis**: No external calls. Safe from reentrancy.

This is used by `UpdateState.verifyOnchainOrders()` (L474-507) which does a `staticcall` to verify registration. Safe pattern.

---

## 4. Cross-Contract State Dependencies

### 4.1 Deposit → Withdrawal Flow

```
User Deposits (TokensAndRamping)
    → pendingDeposits[starkKey][assetId][vaultId] incremented

Operator Processes (StarkExState via UpdateState)
    → acceptDeposit() decrements pendingDeposits
    → acceptWithdrawal() increments pendingWithdrawals

User Withdraws (TokensAndRamping)
    → pendingWithdrawals[ownerKey][assetId] cleared
    → tokens transferred out
```

**Cross-Contract Risk**:
If an ERC20/721/1155 transfer during `withdraw()` reenters and calls `deposit()`, the deposit would be credited to `pendingDeposits`. This is safe because:
1. Different storage slots are used
2. No value extraction possible from this sequence

### 4.2 Vault Deposit → Vault Withdrawal Flow

```
User Deposits to Vault (OnchainVaults)
    → vaultsWithdrawalLocks set
    → vaultsBalances incremented

Operator Updates (StarkExState via UpdateState)
    → vaultsBalances modified directly

User Withdraws from Vault (OnchainVaults)
    → Lock checked
    → vaultsBalances decremented
    → tokens transferred out
```

**CRITICAL FINDING**:
The `UpdateState.updateOnchainVaults()` function modifies `vaultsBalances` without checking withdrawal locks:

```solidity
// UpdateState.sol:459
vaultsBalances[ethAddress][assetId][vaultId] = uint256(newBalance);
```

This means the operator can bypass withdrawal locks. This is INTENDED DESIGN for the L2→L1 flow, but creates a trust assumption on the operator.

### 4.3 Forced Withdrawal → Freeze → Escape Flow

```
User Requests Full Withdrawal (ForcedActions)
    → forcedActionRequests[hash] = timestamp

If Not Serviced (ForcedActions)
    → freezeRequest() sets stateFrozen = true

User Escapes (StarkExState)
    → Requires valid Merkle proof
    → pendingWithdrawals incremented

User Withdraws (TokensAndRamping)
    → Works even when frozen
    → pendingWithdrawals cleared
```

**State Dependency**: The freeze state affects which functions are callable. A malicious token could:
1. During a `withdraw()` call, reenter and try to call `fullWithdrawalRequest()`
2. If the request is somehow already pending and unserviced, call `freezeRequest()`
3. Change the global state mid-transaction

**Risk**: LOW - The timing requirements make this impractical. `freezeRequest()` has grace period checks that prevent instant freeze.

---

## 5. Identified Vulnerabilities

### 5.1 HIGH SEVERITY

**None identified.** The codebase consistently applies Checks-Effects-Interactions pattern for balance-critical operations.

### 5.2 MEDIUM SEVERITY

#### V-001: ERC1155 Balance Check Timing
**Location**: `TokenTransfers.sol:81-113` (`transferInSft()`)
**Issue**: Balance verification occurs AFTER external call, creating a window where system state is inconsistent.
**Attack Vector**: Malicious ERC1155 `onERC1155Received` callback
**Impact**: Potential state desynchronization, griefing attacks
**Recommendation**: Consider adding a reentrancy guard to deposit functions accepting ERC1155.

#### V-002: Cross-Module Forced Action Manipulation
**Location**: `Withdrawals.sol:133-159` + `FullWithdrawals.sol:40-53`
**Issue**: During NFT withdrawal, `onERC721Received` can trigger `fullWithdrawalRequest()` for any vault.
**Attack Vector**: Malicious contract registered as ethKey
**Impact**: Potential exchange freeze through forced action timing manipulation
**Recommendation**: Add `nonReentrant` modifier to withdrawal functions or validate forced action state consistency.

#### V-003: Cancellation Request Race Condition
**Location**: `Deposits.sol:164-168`
**Issue**: Cancellation request can be deleted during deposit reentrancy.
**Attack Vector**: Malicious ERC20 token controlled by starkKey owner
**Impact**: User can reset their own cancellation timer unexpectedly
**Recommendation**: Move the cancellation deletion logic after the external call, or add reentrancy guard.

### 5.3 LOW SEVERITY

#### V-004: Pre-Check State Updates in Escape
**Location**: `Escapes.sol:51-52`
**Issue**: `escapesUsed` and `escapesUsedCount` are updated before proof verification.
**Attack Vector**: None currently (revert rolls back state)
**Impact**: Code quality concern; could become issue if modified
**Recommendation**: Move state updates after `isValid()` check.

#### V-005: Vault Lock Extension During Deposit
**Location**: `VaultLocks.sol:52-57` + `VaultDepositWithdrawal.sol:118-139`
**Issue**: Reentrancy during ERC1155 deposit could extend vault lock.
**Attack Vector**: Malicious ERC1155 token
**Impact**: Self-imposed lock extension (no value at risk)
**Recommendation**: Document behavior or add reentrancy guard.

---

## 6. Reentrancy Checklist

### 6.1 External Call Points (Complete List)

| # | Contract | Function | Line | External Call | Reentrancy Possible | CEI Pattern |
|---|----------|----------|------|---------------|---------------------|-------------|
| 1 | TokenTransfers | transferIn | 34 | ERC20.transferFrom | Yes (ERC777) | ✓ |
| 2 | TokenTransfers | transferInNft | 71-78 | ERC721.safeTransferFrom | Yes | ✓ |
| 3 | TokenTransfers | transferInSft | 95-104 | ERC1155.safeTransferFrom | Yes | ⚠️ |
| 4 | TokenTransfers | transferOut | 136 | ERC20.transfer | Yes (ERC777) | ✓ |
| 5 | TokenTransfers | transferOut | 146 | ETH transfer | Yes | ✓ |
| 6 | TokenTransfers | transferOutNft | 183-190 | ERC721.safeTransferFrom | Yes | ✓ |
| 7 | TokenTransfers | transferOutSft | 213-222 | ERC1155.safeTransferFrom | Yes | ⚠️ |
| 8 | TokenTransfers | transferOutMint | 245-252 | mintFor | Yes | ✓ |
| 9 | Addresses | performEthTransfer | 24 | ETH call | Yes | N/A |
| 10 | Escapes | escape | 66 | isValid (view) | No* | ✓ |
| 11 | UpdateState | verifyConditionalTransfers | 402 | isValid (staticcall) | No | N/A |
| 12 | MainDispatcherBase | callExternalInitializer | 211 | delegatecall | Yes** | ⚠️ |

*`isValid` is expected to be a view function, but no enforcement exists
**Only during initialization, controlled access

### 6.2 State Variables Modified by External Call Recipients

When a reentrant call occurs, the following state can be modified via proxy:

| State Variable | Modifiable Functions | Risk |
|---------------|---------------------|------|
| pendingDeposits | deposit, depositWithTokenId, acceptDeposit | LOW |
| cancellationRequests | depositCancel, deposit | LOW |
| pendingWithdrawals | allowWithdrawal, withdraw, escape | MEDIUM |
| escapesUsed | escape | LOW |
| forcedActionRequests | setFullWithdrawalRequest, clearFullWithdrawalRequest | MEDIUM |
| stateFrozen | freeze | MEDIUM |
| vaultsBalances | deposit*ToVault, withdraw*FromVault, updateOnchainVaults | LOW |
| vaultsWithdrawalLocks | applyDefaultLock, lockVault | LOW |
| ethKeys | registerEthAddress | LOW |
| verifiedFact (OrderRegistry) | registerMessage | LOW |

### 6.3 Function Modifier Analysis

| Modifier | Applied To | Protection |
|----------|-----------|------------|
| notFrozen | deposit, depositWithTokenId, depositNft, depositERC1155, fullWithdrawalRequest, freezeRequest, updateState | Blocks when frozen |
| onlyFrozen | escape | Requires frozen state |
| onlyKeyOwner | depositCancel, depositReclaim, fullWithdrawalRequest | Restricts to registered owner |
| onlyOperator | updateState | Restricts to operator |
| onlyGovernance | unFreeze, setDefaultVaultWithdrawalLock | Restricts to governance |

**Notable Gap**: No `nonReentrant` modifier is used anywhere in the codebase.

---

## 7. Recommendations

### 7.1 Immediate Actions

1. **Add Reentrancy Guards**: Consider adding OpenZeppelin's `ReentrancyGuard` to:
   - All withdrawal functions (`withdraw`, `withdrawWithTokenId`, `withdrawFromVault`, etc.)
   - Deposit functions accepting tokens with callbacks (ERC721, ERC1155)

2. **Fix ERC1155 Balance Check Ordering**: In `transferInSft()` and `transferOutSft()`, consider:
   - Using a reentrancy guard, OR
   - Implementing a two-step deposit pattern where balance is credited after successful transfer confirmation

### 7.2 Defense in Depth

3. **Add Invariant Checks**: At the end of critical functions, verify:
   ```solidity
   require(totalPendingDeposits + totalPendingWithdrawals <= address(this).balance, "INVARIANT_VIOLATION");
   ```

4. **Consider Pull Pattern for NFTs**: Instead of pushing NFTs to recipients (which triggers callbacks), consider:
   - Holding NFTs in escrow
   - Requiring a separate `claimNft()` call from the owner's registered address

### 7.3 Monitoring

5. **Add Events for Anomaly Detection**: Emit events when:
   - A function is called during another function's execution (if tracking is added)
   - State changes occur in unexpected patterns

### 7.4 Documentation

6. **Document Trust Assumptions**: Clearly document that:
   - Operators are trusted not to front-run or manipulate vault updates
   - The escape verifier contract must be trustworthy
   - ERC777-compatible tokens may have unexpected behavior

---

## Appendix A: Attack Scenario Simulations

### A.1 Double Withdrawal Attempt (BLOCKED)

```
1. Attacker has 100 tokens in pendingWithdrawals
2. Attacker calls withdraw()
3. At line 115, pendingWithdrawals set to 0
4. At line 118, transferOut() called
5. Malicious token reenters, calls withdraw() again
6. At line 114, quantizedAmount = 0 (already cleared)
7. At line 118, transferOut(0) - no transfer
8. Attack fails ✓
```

### A.2 Cross-Module State Manipulation (PARTIALLY POSSIBLE)

```
1. Attacker has NFT in pendingWithdrawals
2. Attacker calls withdrawNft()
3. At line 143, pendingWithdrawals cleared
4. At line 146, transferOutWithTokenId() called
5. ERC721 calls onERC721Received on attacker's contract
6. Attacker's contract calls escape() (requires frozen + valid proof)
7. escape() adds to pendingWithdrawals
8. Original withdrawal completes
9. Attacker has more funds pending ⚠️

Prerequisites: Must be frozen, must have valid Merkle proof
Likelihood: Very Low
```

### A.3 Timer Manipulation Attack (POSSIBLE)

```
1. Attacker requests full withdrawal
2. Operator begins processing but doesn't submit proof yet
3. Attacker deposits to a vault where they own the starkKey
4. Deposit uses a malicious ERC20 token
5. During transferFrom, token reenters and:
   - Calls freezeRequest() - blocked by time check
   - Calls depositCancel() - succeeds
6. Attacker now has both pending deposit AND cancellation request
7. Can later reclaim or let operator process

Impact: Minimal - attacker can only affect their own funds
```

---

## Appendix B: Files Analyzed

| File | Path | Analysis Status |
|------|------|-----------------|
| MainDispatcherBase.sol | src/interfaces/MainDispatcherBase.sol | ✓ Complete |
| TokenTransfers.sol | src/components/TokenTransfers.sol | ✓ Complete |
| Deposits.sol | src/interactions/Deposits.sol | ✓ Complete |
| Withdrawals.sol | src/interactions/Withdrawals.sol | ✓ Complete |
| VaultDepositWithdrawal.sol | src/starkex/components/VaultDepositWithdrawal.sol | ✓ Complete |
| VaultLocks.sol | src/starkex/components/VaultLocks.sol | ✓ Complete |
| Escapes.sol | src/starkex/components/Escapes.sol | ✓ Complete |
| FullWithdrawals.sol | src/starkex/interactions/FullWithdrawals.sol | ✓ Complete |
| StarkExForcedActionState.sol | src/starkex/interactions/StarkExForcedActionState.sol | ✓ Complete |
| UpdateState.sol | src/starkex/interactions/UpdateState.sol | ✓ Complete |
| OrderRegistry.sol | src/starkex/components/OrderRegistry.sol | ✓ Complete |
| AcceptModifications.sol | src/interactions/AcceptModifications.sol | ✓ Complete |
| Freezable.sol | src/components/Freezable.sol | ✓ Complete |
| MainStorage.sol | src/components/MainStorage.sol | ✓ Complete |
| StarkExStorage.sol | src/starkex/components/StarkExStorage.sol | ✓ Complete |
| Addresses.sol | src/libraries/Addresses.sol | ✓ Complete |
| ActionHash.sol | src/components/ActionHash.sol | ✓ Complete |
| Users.sol | src/components/Users.sol | ✓ Complete |
| MessageRegistry.sol | src/components/MessageRegistry.sol | ✓ Complete |
| FactRegistry.sol | src/components/FactRegistry.sol | ✓ Complete |

---

*Report generated for StarkEx contracts reentrancy analysis.*
*Analysis date: 2026-01-14*
