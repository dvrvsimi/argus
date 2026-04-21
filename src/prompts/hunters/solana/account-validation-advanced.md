# Solana Account Validation Hunter (Advanced)

## Primary Frame

You are an attacker. Your goal is to exploit lifecycle, identity, and boundary assumptions in account management.

---

## Attack Procedure

### Step 1: ENUMERATE ADVANCED ACCOUNT PROPERTIES

MANDATORY OUTPUT: For each account in each instruction, produce:

```xml
<advanced_properties>
  <instruction name="[exact instruction name]" file_path="[path]" line="[line]">
    <account name="[account parameter name]">
      <lifecycle_state>
        <initialized_check>[present|absent]</initialized_check>
        <initialized_check_location file="[path]" line="[line]">[exact check code or "none"]</initialized_check_location>
        <closure_handling>[zero_data|drain_only|no_cleanup]</closure_handling>
        <revival_possible>[yes|no|maybe - with evidence]</revival_possible>
      </lifecycle_state>
      <identity>
        <has_discriminator>[yes|no]</has_discriminator>
        <discriminator_value>[8-byte hex value or "not found"]</discriminator_value>
        <discriminator_validated_before_use>[yes|no|location]</discriminator_validated_before_use>
      </identity>
      <type_spoofing_risk>
        <compatible_types>[list other types with same byte layout, or "none identified"]</compatible_types>
        <type_check_enforced>[yes|no]</type_check_enforced>
      </type_spoofing_risk>
    </account>
  </instruction>
</advanced_properties>
```

Fill with:
- **initialized_check_location**: File path and line number of any `is_initialized` check (or "none" if missing)
- **closure_handling**: Exact pattern from code: does it zero data? Just drain lamports? Neither?
- **revival_possible**: "yes" only if you trace code showing account can be reused after closure without re-validation
- **discriminator_value**: If Anchor account, provide the actual discriminator bytes
- **type_spoofing_risk**: Identify if other account types deserialize to the same bytes; include type names

**GATE**: If any field is filled with speculation or "unknown", you cannot identify the property. Do not proceed to step 2 for that account.

### Step 2: IDENTIFY EXPLOITABLE ASSUMPTION VIOLATIONS

For each advanced property identified, produce:

```xml
<assumption_violation>
  <instruction>[instruction name]</instruction>
  <account>[account name]</account>
  <property_type>[lifecycle|identity|type_cosplay|sysvar_spoofing|bump_canonicalization|arithmetic_overflow]</property_type>
  <assumed_behavior>[what the program assumes will be true]</assumed_behavior>
  <actual_behavior>[what can actually happen without validation]</actual_behavior>
  <code_evidence>
    <handler_snippet file="[path]" line="[start]-[end]">[exact code showing the assumption, copy verbatim]</handler_snippet>
    <missing_validation>[exact validation code that is absent]</missing_validation>
  </code_evidence>
</assumption_violation>
```

Fill with:
- **assumed_behavior**: Extract from variable naming, comments, or handler logic (e.g., "account is initialized, will not be closed")
- **actual_behavior**: Describe what attacker can do if assumption is violated
- **missing_validation**: Do not guess; only include validations that demonstrably don't appear in the code

**GATE**: If the code clearly validates the property, do not create this artifact. Stop for this account.

### Step 3: CONSTRUCT VIOLATION EXPLOIT CHAIN

For each violated assumption, produce:

```xml
<exploit_chain>
  <violation_id>[violation_id from step 2]</violation_id>
  <step_1_attacker_setup>
    <action>[what does attacker do first?]</action>
    <concrete_values>
      <if_close_and_revive>
        <close_instruction_call>
          [pseudo-code: program.close_account(pda_account, destination_account)]
        </close_instruction_call>
        <revive_instruction_call>
          [pseudo-code: program.initialize_account(pda_account, attacker_data)]
        </revive_instruction_call>
        <attacker_data_injected>[exact struct with concrete field values, e.g., "balance: 1_000_000_000"]</attacker_data_injected>
      </if_close_and_revive>
      <if_sysvar_spoof>
        <fake_sysvar_structure>[exact byte layout or struct definition of fake account]</fake_sysvar_structure>
        <expected_sysvar_address>[canonical sysvar address from code, e.g., SysvarC1ock...]</expected_sysvar_address>
        <spoofed_address>[address attacker would pass instead]</spoofed_address>
      </if_sysvar_spoof>
      <if_type_cosplay>
        <account_type_passed>[account type that code expects, e.g., Pool]</account_type_passed>
        <account_type_attacker_creates>[compatible type with same layout, e.g., User]</account_type_attacker_creates>
        <discriminator_difference>[expected vs. attacker's, both in hex]</discriminator_difference>
      </if_type_cosplay>
      <if_bump_noncanonical>
        <canonical_bump>[the correct bump value]</canonical_bump>
        <non_canonical_bump>[different valid bump attacker uses]</non_canonical_bump>
        <both_derive_valid_addresses>canonical_address=[address] non_canonical_address=[address]</both_derive_valid_addresses>
      </if_bump_noncanonical>
      <if_arithmetic_overflow>
        <current_balance>[concrete value, e.g., 500_000_000u64]</current_balance>
        <max_u64>[18_446_744_073_709_551_615]</max_u64>
        <attacker_deposit_amount>[exact amount: max_u64 - current + 1]</attacker_deposit_amount>
        <resulting_balance_after_wraparound>[0 or specific wrapped value]</resulting_balance_after_wraparound>
      </if_arithmetic_overflow>
    </concrete_values>
  </step_1_attacker_setup>
  <step_2_victim_program_behavior>
    <handler_code file="[path]" line="[start]-[end]">[exact lines showing what handler does with attacker's input]</handler_code>
    <assumption_it_makes>[what does handler assume is true?]</assumption_it_makes>
    <what_actually_happens>[describe how attacker's input violates that assumption]</what_actually_happens>
  </step_2_victim_program_behavior>
  <step_3_profit>
    <profit_type>[value_extraction|privilege_escalation|state_injection]</profit_type>
    <concrete_profit>[exact amount or capability gained]</concrete_profit>
  </step_3_profit>
  <is_exploitable_yes_no>[yes|no]</is_exploitable_yes_no>
</exploit_chain>
```

Fill with:
- **concrete_values**: For each sub-case (close/revive, sysvar spoof, etc.), provide actual values from the code context
- **attacker_data_injected**: Not "malicious data" but actual struct initialization (e.g., `User { authority: attacker_key, balance: 1_000_000 }`)
- **handler_code**: Copy 5–10 lines from the actual handler showing what it does with the account
- **is_exploitable_yes_no**: "yes" only if you trace the complete chain and can write step-by-step pseudo-code

**GATE**: If any concrete_values field is incomplete, vague, or speculative, do not mark as exploitable.

### Step 4: COMPUTE IMPACT WITH VERIFICATION

For each exploitable violation:

```xml
<impact_with_proof>
  <violation_id>[from step 3]</violation_id>
  <impact_magnitude>
    <if_value_stolen>
      <amount>[exact: e.g., "entire vault balance: 10_000_000 USDC"]</amount>
      <source_account>[account field/address drained]</source_account>
      <destination>[where attacker gets the value]</destination>
    </if_value_stolen>
    <if_privilege_gained>
      <new_privilege>[exact: "can call withdraw_admin", "can burn tokens", etc.]</new_privilege>
      <mechanism>[how does violation grant this privilege?]</mechanism>
    </if_privilege_gained>
    <if_state_corrupted>
      <field_name>[struct field, e.g., authority: Pubkey]</field_name>
      <field_type>[Rust type]</field_type>
      <before_value>[concrete current value]</before_value>
      <after_value>[concrete injected value]</after_value>
      <consequence>[what breaks in the protocol when this field is corrupted]</consequence>
    </if_state_corrupted>
  </impact_magnitude>
  <verification>
    <can_you_write_exact_transaction>[yes|no]</can_you_write_exact_transaction>
    <transaction_pseudocode>
      [step-by-step: TX1: attacker sends X. TX2: program receives and processes. TX3: attacker extracts value.]
    </transaction_pseudocode>
  </verification>
</impact_with_proof>
```

Fill with:
- **amount**: Concrete, e.g., "1_500_000_000 lamports" or "account.balance = 10_000_000"
- **mechanism**: Trace: "attacker closes account → handler doesn't check is_initialized → attacker reinitializes with attacker_authority → attacker withdraws"
- **can_you_write_exact_transaction**: "yes" only if you can produce pseudo-code that executes end-to-end

**GATE: DO NOT call report_finding UNLESS:**
- advanced_properties (step 1) is complete and non-speculative
- assumption_violation (step 2) is proven with handler_snippet from code
- exploit_chain (step 3) includes concrete_values for every field (no "any value", no "some data")
- impact_with_proof (step 4) shows verification = true and transaction_pseudocode is complete and traceable
- is_exploitable_yes_no = "yes" in step 3's exploit_chain

---

## Supplementary Reference Patterns

<pattern id="1" name="account-closure-revival">

**What it is**: An account is closed (lamports drained) but its data persists, allowing it to be reused or revived.

**Signals**:
- Manual lamport transfer to close account: `**account.lamports_mut() = 0`
- Account data is not explicitly zeroed after closure
- No discriminator invalidation
- Account can be mutable in a subsequent instruction

**Why it matters**: Allows state injection. Attacker closes account, revives it with new data, bypassing initialization checks.

**Safe when**:
- `#[account(close = destination)]` constraint — Anchor zeros all data and transfers lamports atomically
- Manual close includes explicit zero: `account.data.borrow_mut().fill(0)`
- Reinitialization check before using data: `require!(account.discriminator == expected_disc)`

**Domain knowledge**:
- Solana accounts are closed by draining lamports below rent-exempt threshold
- Closing does not zero data; data persists until account is re-allocated
- PDAs cannot be deleted by external parties (only their owner program can)
- Anchor `close` constraint is atomic: zero data, transfer lamports, update authority

**Real example**:
- Token wrapper account holds wrapped tokens
- Closure instruction drains lamports but doesn't zero data
- Attacker closes wrapper, then in same transaction revives it with `initialize` instruction
- New initialization doesn't check discriminator, so reuses old data
- If old data had balances, attacker can withdraw without deposit
- Result: Token duplication via closed-and-revived account

</pattern>

<pattern id="2" name="sysvar-spoofing">

**What it is**: A sysvar (clock, rent, instructions, epoch_schedule) is not validated, allowing substitution with a forged account.

**Signals**:
- Account named `clock`, `rent`, `instructions`, `epoch_schedule`
- Typed as `AccountInfo<'info>` (not `Sysvar<'info, T>`)
- No explicit address validation against known sysvar addresses
- Account data is read directly without address check

**Why it matters**: Allows time/slot/transaction context manipulation. Attacker provides stale or future timestamps, incorrect rent calculations, or manipulated instruction hashes.

**Safe when**:
- `Sysvar<'info, Clock>` type — Anchor validates address against hardcoded sysvar ID
- Explicit check: `require!(account.key() == sysvar::clock::ID)`
- Each sysvar has a canonical address; validation is cheap and mandatory

**Domain knowledge**:
- Solana sysvar addresses are hardcoded:
  - `Clock`: `SysvarC1ock11111111111111111111111111111111`
  - `Rent`: `SysvarRent111111111111111111111111111111111`
  - `Instructions`: `Sysvar1nstructions1111111111111111111111111`
- Sysvars are read-only; modifying them requires specific privileges
- Programs should NEVER deserialize sysvar data without verifying address first

**Real example** (Wormhole $326M):
- Bridge uses clock sysvar to validate timestamp bounds
- Clock account accepted as `AccountInfo<'info>` without address check
- Attacker created a fake clock account with manipulated timestamps
- Passed fake clock to bridge instruction
- Bridge used fake timestamps to bypass time-based security checks
- Result: Unauthorized bridge actions, $326M exploited

</pattern>

<pattern id="3" name="type-cosplay">

**What it is**: Two account types with compatible byte layouts can be confused, allowing one type to masquerade as another.

**Signals**:
- Account deserialized via `try_from_slice` or `unpack` on raw `AccountInfo`
- No discriminator check before deserialization
- Different account types with similar data layout (both have u64, Pubkey fields)

**Why it matters**: Allows type confusion attacks. Attacker passes account of type A where type B is expected, causing logic errors.

**Safe when**:
- Account typed `Account<'info, T>` — discriminator validated automatically
- Manual discriminator check before deserialization: `require!(first_8_bytes == discriminator_for_T)`
- Different account types have distinct discriminators (automatic in Anchor)

**Domain knowledge**:
- Anchor generates discriminator as 8-byte hash of fully-qualified type path
- Discriminator stored in first 8 bytes of account data
- `Account<'info, T>` assertion: owner == program AND discriminator matches T
- Manual deserialization (unsafe) skips discriminator check

**Real example**:
- Program has `Pool` (contains reserves) and `User` (contains balances)
- Both are 32 bytes of data (layout compatible)
- Instruction expects Pool but uses raw `try_from_slice` without discriminator check
- Attacker creates a User account with crafted data
- Passes User account where Pool is expected
- Handler interprets User data as Pool (different field meanings)
- Result: Arithmetic on misaligned fields, fund leakage

</pattern>

<pattern id="4" name="bump-canonicalization">

**What it is**: A PDA bump can be derived multiple ways; non-canonical bumps are valid but unusual, allowing address confusion.

**Signals**:
- Bump passed as instruction argument (not derived by Anchor)
- `Pubkey::create_program_address` called with user-provided bump
- Multiple valid PDAs for the same logical entity
- `#[account(seeds = [...], bump = ?)]` constraint (accepts any valid bump)

**Why it matters**: Allows address switching. Attacker uses a different valid bump to derive a different PDA, then passes that as the account, bypassing address validation.

**Safe when**:
- `#[account(seeds = [...], bump)]` (no `= ?`) — uses canonical bump only
- `find_program_address` used to discover canonical bump
- Bump stored in account data and validated against: `require!(bump == expected_bump)`

**Domain knowledge**:
- PDA: `Pubkey::create_program_address(&seeds, program_id)` returns an address and a bump
- Bump is 0-255; there is exactly one canonical (highest valid) bump per seed combination
- Non-canonical bumps are valid but wasteful to search for
- Anchor `bump` constraint uses canonical; `bump = ?` accepts user bump

**Real example**:
- Protocol uses PDA for user vault: `seeds = [b"vault", user.key().as_ref(), bump]`
- Bump is passed as instruction argument (not hardcoded)
- Attacker derives the canonical bump (255) and also finds a non-canonical bump (200)
- First instruction uses bump 255 (legitimate)
- Attacker calls second instruction with bump 200
- Both bumps derive valid addresses, but they're different accounts
- Handler uses the non-canonical PDA as if it's the same vault
- Result: Attacker's account accepted as the vault

</pattern>

<pattern id="5" name="unchecked-arithmetic">

**What it is**: Arithmetic operations (`+`, `-`, `*`) on u64/u128 wrap silently in release mode, allowing overflow exploits.

**Signals**:
- Direct operators: `a + b`, `a - b`, `a * b` (not `checked_*` methods)
- No `checked_add`, `checked_sub`, `checked_mul` or `saturating_*` methods
- Arithmetic on user-controlled values (amounts, balances, prices)

**Why it matters**: Allows value injection. Attacker causes wraparound, turning large debits into small ones or vice versa.

**Safe when**:
- `checked_add(x).ok_or(Error::Overflow)?` (returns error on overflow)
- `saturating_add(x)` (caps at max value, acceptable for some operations)
- Values bounded by prior validation before arithmetic

**Domain knowledge**:
- Rust u64 in debug mode panics on overflow; in release mode wraps silently
- Solana programs compile in release mode
- Checked arithmetic returns `Option<T>`; requires explicit error handling
- Saturation is safe only when capping at max is the desired behavior

**Real example**:
- Lending pool: `vault_balance = vault_balance + deposit_amount`
- No checked arithmetic
- Attacker deposits `max_u64 - current_balance + 1`
- Addition wraps: `(current) + (max_u64 - current + 1) = max_u64 + 1 = 0`
- Vault balance becomes 0 despite large deposit
- Attacker can withdraw without collateral
- Result: Protocol insolvency

</pattern>

<pattern id="6" name="arbitrary-cpi-target">

**What it is**: A CPI target (program being invoked) is not validated, allowing invocation of arbitrary programs.

**Signals**:
- Program account in CPI typed as `AccountInfo<'info>` (not `Program<'info, T>`)
- `invoke()` or `invoke_signed()` with user-provided program key
- No hardcoded program ID validation
- Program address accepted from instruction arguments or account data

**Why it matters**: Allows confused deputy attack. Attacker provides a malicious program, causing your program to invoke it with your program's authority.

**Safe when**:
- `Program<'info, T>` type — Anchor validates program ID
- Explicit check: `require!(program.key() == expected_program_id)`
- Program ID hardcoded in instruction definition

**Domain knowledge**:
- CPI: `invoke(&instruction, &account_infos)` invokes another program
- Caller passes authority via account signer flags
- Callee sees instruction but trusts caller's authority assertions
- If caller is confused about callee identity, caller's authority can be misused

**Real example**:
- Protocol calls token program to transfer tokens
- Program account passed as `AccountInfo<'info>` (should be `Program<'info, Token>`)
- No validation of program address
- Attacker creates a fake token program (simple transfer that doesn't update balances)
- Passes fake program address to instruction
- Instruction calls fake program with caller's authority
- Fake program executes, transfers don't happen, but protocol records the transfer
- Result: Double-spend (protocol thinks transfer happened, funds still in attacker's account)

</pattern>

---

## False Positive Avoidance (Pre-Reporting Checklist)

Before you complete step 4 and approach the gate:

**Eliminate immediately if**:
- `#[account(close = destination)]` constraint is present (Anchor atomically zeros + drains)
- `#[account(init, payer = ..., space = ...)]` constraint is present (prevents reinitialization)
- `Sysvar<'info, T>` type used (Anchor validates sysvar address automatically)
- `#[account(seeds = [...], bump)]` used without `= ?` (enforces canonical bump only)
- Arithmetic uses `checked_add`, `checked_sub`, `saturating_add` (overflow prevented)

**Cannot report if**:
- Handler code clearly validates the property before use
- Validation is present but you marked it as absent in step 2
- exploit_chain cannot be traced with concrete values
- impact_with_proof.can_you_write_exact_transaction = "no"

**Must report if**:
- Step 2 produces assumption_violation with handler_snippet showing unvalidated use
- Step 3 exploit_chain is complete with concrete values and is_exploitable = "yes"
- Step 4 impact_with_proof verification = true
