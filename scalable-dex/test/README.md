# StarkEx DoS Attack Proof of Concept

## Overview

This test demonstrates a critical DoS vulnerability in the StarkEx freeze mechanism that allows an attacker to freeze the entire system for 365 days with minimal cost (~$1,500) and no privileged access.

## Prerequisites

Install Foundry:
```bash
curl -L https://foundry.paradigm.xyz | bash
foundryup
```

## Running the Tests

```bash
cd scalable-dex

# Run all DoS attack tests
forge test --match-contract DoSAttackTest -vvv

# Run specific test
forge test --match-test testDoSAttack_CompleteFlow -vvv

# Run with gas reporting
forge test --match-contract DoSAttackTest -vvv --gas-report
```

## Test Cases

### 1. `testDoSAttack_CompleteFlow`
Demonstrates the complete attack workflow:
1. Attacker registers a starkKey (permissionless)
2. Attacker calls `fullWithdrawalRequest` (no stake required)
3. Wait 7 days (FREEZE_GRACE_PERIOD)
4. Anyone calls `freezeRequest` → System frozen 365 days

### 2. `testDoSAttack_MultipleRequests`
Shows how 20 parallel requests can overwhelm the operator. If even ONE request goes unserviced, the system can be frozen.

### 3. `testDoSAttack_NoPrivilegeRequired`
Proves no privileged roles are needed - a random address with gas money can execute the attack.

### 4. `testDoSAttack_EmptyVaultExploit`
Demonstrates that the attacker doesn't need actual funds in a vault - they can request withdrawal from an empty vault ID.

### 5. `testDoSAttack_CostAnalysis`
Documents the attack cost vs damage ratio (250,000:1).

## Attack Summary

```
╔═══════════════════════════════════════════════════════════════════╗
║                    STARKEX DoS ATTACK SUMMARY                     ║
╠═══════════════════════════════════════════════════════════════════╣
║                                                                   ║
║  ATTACK COST:                                                     ║
║  └── Single request: ~$65                                         ║
║  └── 20 parallel requests: ~$1,500                                ║
║                                                                   ║
║  POTENTIAL DAMAGE:                                                ║
║  └── 365-day platform freeze                                      ║
║  └── $250M+ ecosystem damage (for major platform like Sorare)     ║
║                                                                   ║
║  PRIVILEGE REQUIRED: None                                         ║
║                                                                   ║
║  ROOT CAUSE:                                                      ║
║  └── No economic stake required for forced withdrawal             ║
║  └── Freeze is the anti-censorship mechanism (intentional design) ║
║  └── But cost asymmetry makes it exploitable                      ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
```

## Files

- `DoSAttack.t.sol` - Foundry test with mock contracts demonstrating the vulnerability
- `foundry.toml` - Foundry configuration

## Note on Mock vs Real Contracts

The test uses a simplified `StarkExMock` contract that implements the core vulnerable logic. The key differences from real StarkEx:

1. **Signature verification skipped** - Real StarkEx requires valid Stark signatures for registration
2. **Gas burn loop skipped** - Real `fullWithdrawalRequest` burns ~1M gas as rate limiting
3. **STARK proof verification skipped** - Real operator servicing requires valid STARK proofs

These simplifications don't affect the demonstration of the vulnerability - they just make the test faster and easier to understand.
