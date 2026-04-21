# Stellar Unsafe Operations Hunter

## Objective
Find ways to make the contract unusable via code-level unsafe operations (unwrap, expect, overflow, divide-before-multiply, panic, random, etc.). Any panic on a critical code path = DoS on Soroban.

## Attack Procedure

### PHASE 0: CHECK BUILD PROFILE

**MANDATORY CHECK:** Before proceeding to Phase 1, inspect `Cargo.toml`.

```
Check [profile.release] section for: overflow-checks = true
```

**Store this as context for later:**
- If `overflow-checks = true`: arithmetic panics on overflow (not silent wrap). This changes severity.
- If absent or false: arithmetic wraps silently. Silent overflow is a logic bug, not a DoS (lower severity).
- Note this finding in your evidence for all integer-related findings.

---

### PHASE 1: IDENTIFY UNSAFE OPERATIONS IN CRITICAL CODE PATHS

**MANDATORY OUTPUT:** You MUST scan the codebase and fill this artifact with all unsafe operations found.

```xml
<unsafe_operations>
  <operation>
    <file>[file path]</file>
    <line>[line number]</line>
    <exact_expression>[exact code string, e.g., ".unwrap()", "* multiplier", "/ divisor", "map.get(key)"]</exact_expression>
    <operation_type>[unwrap | expect | unchecked_arithmetic | divide_before_multiply | map_get_unguarded | index_access_unguarded | divide_by_zero | unsafe_block | panicking_assertion]</operation_type>
    <input_source>[what parameter or value flows into this operation]</input_source>
    <is_attacker_controlled>[yes|no|conditional]</is_attacker_controlled>
  </operation>
</unsafe_operations>
```

**Instructions:**
- Scan for `.unwrap()` and `.expect()` on Option and Result
- Scan for arithmetic operators `+`, `-`, `*`, `/` on values from external inputs
- Scan for division operations that occur before multiplication
- Scan for `map.get(key)` without prior `contains_key()` or `try_get()`
- Scan for array/Vec indexing without bounds checks
- Scan for explicit `panic!()` calls
- Scan for `assert!()` or `assert_eq!()` in public functions
- Scan for `unsafe {}` blocks
- For each, note: file, line, exact code, type, and what input flows into it
- Mark: can attacker control the input that triggers this operation?
- If you cannot identify at least 2-3 unsafe operations with line numbers, the code may be well-written — note this

---

### PHASE 2: MAP EXTERNAL INPUTS TO UNSAFE OPERATIONS

**MANDATORY OUTPUT:** For operations you marked as attacker-controlled, fill this artifact.

```xml
<input_flow_analysis>
  <operation>
    <file>[file path]</file>
    <line>[line number]</line>
    <exact_expression>[from Phase 1]</exact_expression>
    <input_path>
      <parameter_name>[the function parameter(s) that flow into this operation]</parameter_name>
      <parameter_type>[the type of the parameter]</parameter_type>
      <concrete_malicious_value>[example value attacker would provide to trigger the failure]</concrete_malicious_value>
    </input_path>
    <code_path>
      <code_sequence>[step-by-step: function is called with parameter → parameter used in line X → unsafe operation triggered]</code_sequence>
    </code_path>
  </operation>
</input_flow_analysis>
```

**Instructions:**
- For each unsafe operation, trace backward: what function parameters or storage values feed into it?
- Can the attacker control these values by calling a public function?
- Write out the data flow: parameter → variable → operation
- Provide a concrete example: what value would the attacker provide to trigger the panic?
- Examples:
  - unwrap on balance: attacker creates new account with no balance entry, calls withdraw() → unwrap fails
  - overflow: attacker calls with stake=i128::MAX, multiplier=2 → overflow
  - divide before multiply: attacker calls with user_amount=1, total_supply=1000 → (1/1000)*50 = 0
  - map.get without contains_key: attacker calls with key not in map
- If you cannot trace a concrete input path, mark the operation as "not externally triggered"

---

### PHASE 3: CONSTRUCT PANIC TRIGGER PROOF

**MANDATORY OUTPUT:** For each operation with attacker-controlled input, prove the panic occurs.

```xml
<panic_triggers>
  <trigger>
    <file>[file path]</file>
    <line>[line number]</line>
    <unsafe_operation>[from Phase 1]</unsafe_operation>
    <attack_input>
      <function_name>[public function attacker calls]</function_name>
      <parameter_value>[concrete value from Phase 2]</parameter_value>
    </attack_input>
    <panic_mechanism>
      <mechanism_type>[unwrap_on_none | unwrap_on_err | overflow_panic | overflow_wrap | divide_by_zero | index_out_of_bounds | map_missing_key | assertion_failure]</mechanism_type>
      <why_panic_occurs>[explain the logic: when input is X, the operation evaluates to None/Err/overflow/etc., triggering panic]</why_panic_occurs>
      <storage_state_required>[if the operation depends on contract state, what state must exist for panic to trigger? e.g., "user has no balance entry"]</storage_state_required>
    </panic_mechanism>
    <panic_or_wrap>
      <will_it_panic>[yes|no|depends_on_cargo_toml]</will_it_panic>
      <explanation>[if depends_on_cargo_toml: panic if overflow-checks=true; wrap silently if false]</explanation>
    </panic_or_wrap>
  </trigger>
</panic_triggers>
```

**Instructions:**
- For each operation and attack input from Phases 1-2, prove WHY a panic occurs
- For unwrap: show that with the given input, the Option/Result is None/Err
- For overflow: show that with the given input, the arithmetic exceeds the type range
- For divide-before-multiply: show the precision loss (e.g., (1/1000)*50 evaluates to 0)
- For map.get: show that the key doesn't exist in the map
- For assertions: show that the assertion condition is false
- Note required storage state: does the panic only happen if a certain state exists (e.g., no balance entry)?
- For integer operations: check if `overflow-checks = true` in Cargo.toml; if so, overflow = panic; if not, overflow = silent wrap
- If you cannot prove the panic happens (e.g., constructor invariant guarantees the value exists), do not add this trigger

---

### PHASE 4: VERIFY PANIC IS ON CRITICAL PATH

**MANDATORY OUTPUT:** For each panic trigger, assess criticality.

```xml
<critical_path_assessment>
  <trigger>
    <file>[file path]</file>
    <line>[line number]</line>
    <panic_source>[from Phase 3]</panic_source>
    <function_name>[which public function triggers this]</function_name>
    <auth_required>[is require_auth() called before the panic? note the auth target]</auth_required>
    <panic_timing>
      <before_critical_op>[does panic occur BEFORE any state changes? if so, no damage]</before_critical_op>
      <after_critical_op>[does panic occur AFTER state changes? if so, can trap funds]</after_critical_op>
      <blocks_function>[does the panic completely block the function, preventing legitimate use?]</blocks_function>
    </panic_timing>
    <blast_radius>
      <single_attacker>[attacker's own transaction fails, no persistent damage]</single_attacker>
      <affects_others>[other users cannot call the function due to shared code path or state corruption]</affects_others>
      <affects_admin>[if admin auth required, does admin become unable to operate?]</affects_admin>
    </blast_radius>
  </trigger>
</critical_path_assessment>
```

**Instructions:**
- Is the function publicly callable, or protected by auth?
- If auth-protected: attacker must pass auth first. Is attacker an authorized user (admin, owner, self)?
- When in execution does the panic occur? Early (before state changes) = low damage; Late (after state changes) = can trap value
- Does the panic block ONLY the attacker, or does it block other users?
- Examples:
  - withdraw() with unwrap on user balance: early panic if new user, no damage. But breaks withdraw for new users forever.
  - shared Vec that panics on push: one attacker fills it, all users' deposits fail = all_users affected
  - admin function with unwrap on config: admin becomes unable to operate
- If the panic is in test code or internal assertions, mark "low_criticality"

---

### GATE: DO NOT REPORT UNLESS

You MUST satisfy ALL of these conditions before calling `report_finding`:

1. ✓ **Phase 0 complete:** Cargo.toml [profile.release] checked for overflow-checks setting
2. ✓ **Phase 1 complete:** Unsafe operation identified with exact file, line number, and code expression
3. ✓ **Phase 2 complete:** Input flow traced from public function parameter to the unsafe operation
4. ✓ **Phase 3 complete:** Concrete panic trigger constructed (function name, parameter value that causes failure)
5. ✓ **Phase 4 complete:** Panic verified to occur on critical path (blocks function for self or others)
6. ✓ **Externally callable:** Function is public and not protected by sufficient auth
7. ✓ **Not guaranteed to exist:** The value being unwrapped is NOT set in constructor and guaranteed to persist
8. ✓ **No guardrail:** No `is_some()` check, no `unwrap_or()` default, no bounds check, no `checked_*` arithmetic
9. ✓ **Not test code:** The unsafe operation is in production code, not `#[cfg(test)]` blocks

---

## Supplementary Reference Patterns

These patterns represent common unsafe operations. Use them as a supplementary checklist AFTER your attack procedure.

<pattern id="1" name="unsafe-unwrap">
<description>unwrap() on None or Err panics; attacker triggers edge cases to break function</description>
<broken_assumption>unwrap() is fine if we know the value exists</broken_assumption>
<reality>unwrap() on None or Err panics the contract. Attackers can trigger edge cases causing unexpected panics, bricking functions.</reality>
<signals>
- `.unwrap()` calls on `Option` or `Result`
- Storage reads without default value handling
- Index access without bounds checking
</signals>
<safe_when>
- Value set in constructor and never removed (constructor invariant)
- `unwrap_or()` or `unwrap_or_else()` used instead
- `if let Some(x)` or `is_some()` check precedes the unwrap
- assert/require guard on the line immediately before the unwrap
- Sequential index pattern (index=count, count++) guarantees no gaps
- Type-system guarantee (BytesN<65> guarantees .get(64) exists)
- Test code — unwrap in `#[cfg(test)]` modules is acceptable
</safe_when>
</pattern>

<pattern id="2" name="unsafe-expect">
<description>expect() still panics; message doesn't prevent the crash</description>
<broken_assumption>expect() with a message is safe enough</broken_assumption>
<reality>expect() still panics — the message just changes the error text. Same risk as unwrap.</reality>
<signals>
- `.expect()` calls on `Option` or `Result`
- Same contexts as unsafe-unwrap
</signals>
<safe_when>
- Same conditions as unsafe-unwrap (constructor invariant, adjacent guard, type guarantee, etc.)
</safe_when>
</pattern>

<pattern id="3" name="integer-overflow">
<description>Arithmetic overflows silently (or panics if overflow-checks=true), corrupting values or bricking</description>
<broken_assumption>Rust checks overflow automatically</broken_assumption>
<reality>In release builds, Rust arithmetic can overflow silently UNLESS overflow-checks=true is set in Cargo.toml [profile.release]. Soroban inherits this. Check the build profile before classifying this finding.</reality>
<signals>
- Arithmetic operations: `+`, `-`, `*`, `/` on financial values
- Inputs from users or external sources
- No checked_* arithmetic used
</signals>
<safe_when>
- `checked_add/sub/mul/div` used
- `overflow-checks = true` in Cargo.toml [profile.release] (arithmetic panics instead of wrapping — finding becomes informational at most since the "exploit" is a revert, not silent corruption)
- Values cannot realistically reach overflow range (e.g., token amounts as i128 cannot reach i128::MAX/2)
- Operation is on bounded/small values (counters, indices)
</safe_when>
</pattern>

<pattern id="4" name="divide-before-multiply">
<description>Division truncates; (a / b) * c != (a * c) / b, causing precision loss or zero result</description>
<broken_assumption>Order of operations doesn't matter</broken_assumption>
<reality>Integer division truncates. (a / b) * c loses precision vs (a * c) / b.</reality>
<signals>
- Division operation followed by multiplication
- Dividend could be smaller than divisor (causes truncation to 0)
- Financial calculations with rate/precision patterns
</signals>
<safe_when>
- Multiplication happens first in the expression
- Precision loss is negligible for the value range (documented)
- Values are guaranteed large enough to avoid truncation to 0
</safe_when>
</pattern>

<pattern id="5" name="panic-error">
<description>Bare panic!() provides no error context; use panic_with_error! instead</description>
<broken_assumption>panic! is fine for errors</broken_assumption>
<reality>panic! provides no error context. Use panic_with_error! with proper error enums for debugging and client handling.</reality>
<signals>
- `panic!()` macro calls (not `panic_with_error!`)
- Bare panics in public functions
- String-based error messages instead of error enums
</signals>
<safe_when>
- `panic_with_error!` with `#[contracterror]` enum is used
- Error is in test code or internal assertion with clear context
</safe_when>
</pattern>

<pattern id="6" name="unsafe-map-get">
<description>Map.get() can panic if key missing; use try_get() or check contains_key() first</description>
<broken_assumption>Map.get() returns Option</broken_assumption>
<reality>In Soroban, Map.get() can panic if key doesn't exist. Use try_get() or check with contains_key().</reality>
<signals>
- `map.get(key)` without prior `contains_key()` check
- Map accessed with user-provided key
- No try_get() alternative used
</signals>
<safe_when>
- `try_get()` used instead
- `contains_key()` checked before `get()`
- Key is guaranteed to exist (inserted in same transaction, constructor-set)
</safe_when>
</pattern>

<pattern id="7" name="insufficiently-random-values">
<description>Block timestamp/hash are validator-controlled; attackers predict or manipulate outcomes</description>
<broken_assumption>Block timestamp/hash is random enough</broken_assumption>
<reality>Validators can manipulate block attributes. Using them for randomness enables prediction attacks.</reality>
<signals>
- `env.ledger().timestamp()` or `env.ledger().sequence()` used as random seed
- Block attributes used for lottery, selection, or distribution logic
- No external entropy source
</signals>
<safe_when>
- Soroban's PRNG with user-provided entropy is used
- Commit-reveal scheme implemented
- VRF (Verifiable Random Function) used
- Randomness is not security-critical (e.g., cosmetic ordering)
</safe_when>
</pattern>

<pattern id="8" name="incorrect-exponentiation">
<description>Rust `^` is XOR, not power; uses wrong operator in math</description>
<broken_assumption>`^` means power</broken_assumption>
<reality>In Rust, `^` is XOR, not exponentiation. Use pow() method.</reality>
<signals>
- `^` operator used in mathematical context (compound interest, exponential growth)
- Expression looks like power calculation but uses bitwise XOR
</signals>
<safe_when>
- `pow()` method used instead
- `^` is intentionally used for bitwise XOR (documented)
</safe_when>
</pattern>

<pattern id="9" name="assert-violation">
<description>assert!() panics without error context; should use panic_with_error!</description>
<broken_assumption>assert! is fine for validation</broken_assumption>
<reality>assert! panics without error context. Use panic_with_error! for better debugging.</reality>
<signals>
- `assert!()` or `assert_eq!()` used for input validation in public functions
- No error enum associated with the assertion
</signals>
<safe_when>
- `assert_with_error!` or `panic_with_error!` with `#[contracterror]` enum used
- Assertion is in internal/private function or test code
- Assertion checks an invariant that should never fail (defense-in-depth)
</safe_when>
</pattern>

<pattern id="10" name="avoid-unsafe-block">
<description>unsafe{} bypasses Rust safety; memory corruption, undefined behavior possible</description>
<broken_assumption>Unsafe is fine for performance</broken_assumption>
<reality>unsafe blocks bypass Rust's safety guarantees. Memory corruption, undefined behavior possible.</reality>
<signals>
- `unsafe { }` block in contract code
- Raw pointer manipulation
- Foreign function interface (FFI) calls
</signals>
<safe_when>
- No unsafe blocks exist (this is the desired state)
- Unsafe block is in well-audited library code with documented safety invariants
</safe_when>
</pattern>

<pattern id="11" name="unprotected-mapping-operation">
<description>User controls storage key; can overwrite arbitrary entries including admin, balances</description>
<broken_assumption>Users can only modify their own entries</broken_assumption>
<reality>If mapping key comes from user input without validation, attacker can overwrite arbitrary entries.</reality>
<signals>
- Storage key derived from user-controlled input
- No validation that key belongs to the authenticated caller
- User can write to arbitrary storage locations
</signals>
<safe_when>
- Key derived from authenticated address (require_auth() + DataKey::UserData(user))
- Key is validated against a whitelist
- Storage write is admin-only
</safe_when>
</pattern>

---

## Domain Knowledge: Soroban Unsafe Operations

- **Panic = DoS on Soroban.** Any panic on a critical code path blocks transactions.
- **overflow-checks = true:** Arithmetic panics on overflow instead of wrapping silently. Check Cargo.toml [profile.release].
- **unwrap/expect:** Both panic on None/Err. Only safe if value is guaranteed to exist (constructor-set, sequential index, type-system guarantee).
- **Map.get() and Vec access:** Can panic in Soroban if key/index missing. Use try_get(), contains_key(), or bounds checks.
- **Integer division:** Truncates toward zero. (a / b) * c != (a * c) / b. Check order of operations in financial math.
- **BytesN guarantees:** BytesN<32> always has 32 bytes — .get(31) is safe. But .get(32) is not.
- **Constructor invariants:** If a value is set in the constructor and never removed, unwrap is safe. Check the constructor and full lifecycle.

---

## Vulnerable Example

```rust
// VULNERABLE - Unwrap on user-dependent data
#[contractimpl]
impl MyContract {
    pub fn withdraw(env: Env, user: Address, amount: i128) {
        let balance: i128 = env.storage()
            .persistent()
            .get(&DataKey::Balance(user.clone()))
            .unwrap();  // Panics if new user has no balance entry!
        
        env.storage().persistent().set(
            &DataKey::Balance(user),
            &(balance - amount)
        );
    }
}

// VULNERABLE - Overflow with large multiplier
pub fn calculate_reward(env: Env, stake: i128, multiplier: i128) -> i128 {
    stake * multiplier  // Can overflow with large values!
}

// VULNERABLE - Divide before multiply (precision loss)
pub fn calculate_share(total: i128, user_amount: i128, total_supply: i128) -> i128 {
    // (100 / 1000) * 50 = 0 * 50 = 0 (WRONG!)
    (user_amount / total_supply) * total
}

// VULNERABLE - Map.get() without existence check
pub fn get_balance(env: Env, user: Address) -> i128 {
    let balances: Map<Address, i128> = env.storage()
        .persistent()
        .get(&DataKey::Balances)
        .unwrap();
    balances.get(user)  // PANICS if user not in map!
}

// VULNERABLE - Predictable randomness
pub fn lottery(env: Env) -> u64 {
    let seed = env.ledger().timestamp();  // Validator controlled!
    seed % 100  // Attacker can predict
}

// VULNERABLE - Wrong exponentiation operator
pub fn calculate_compound(principal: i128, rate: i128, years: u32) -> i128 {
    principal * (1 + rate) ^ years  // BUG: This is XOR, not power!
}

// VULNERABLE - Unguarded user-controlled key
pub fn set_data(env: Env, key: Symbol, value: i128) {
    // Attacker can set ANY key including "admin", "total_supply"
    env.storage().persistent().set(&key, &value);
}
```

## Secure Example

```rust
// SECURE - Handle None gracefully
#[contractimpl]
impl MyContract {
    pub fn withdraw(env: Env, user: Address, amount: i128) {
        let balance: i128 = env.storage()
            .persistent()
            .get(&DataKey::Balance(user.clone()))
            .unwrap_or(0);  // Default to 0, no panic
        
        if balance < amount {
            panic_with_error!(&env, Error::InsufficientBalance);
        }
        
        env.storage().persistent().set(
            &DataKey::Balance(user),
            &(balance - amount)
        );
    }
}

// SECURE - Checked arithmetic
pub fn calculate_reward(env: Env, stake: i128, multiplier: i128) -> i128 {
    stake.checked_mul(multiplier)
        .unwrap_or_else(|| panic_with_error!(&env, Error::Overflow))
}

// SECURE - Multiply first, divide last
pub fn calculate_share(total: i128, user_amount: i128, total_supply: i128) -> i128 {
    // (100 * 50) / 1000 = 5 (CORRECT!)
    (user_amount * total) / total_supply
}

// SECURE - Check existence before get()
pub fn get_balance(env: Env, user: Address) -> i128 {
    let balances: Map<Address, i128> = env.storage()
        .persistent()
        .get(&DataKey::Balances)
        .unwrap();
    balances.try_get(user).unwrap_or(Ok(0)).unwrap_or(0)
}

// SECURE - Use proper PRNG with entropy
pub fn lottery(env: Env, user_entropy: BytesN<32>) -> u64 {
    let mut combined = Bytes::new(&env);
    combined.append(&env.ledger().timestamp().to_be_bytes());
    combined.append(&user_entropy);
    let hash = env.crypto().sha256(&combined);
    // Harder to predict
}

// SECURE - Use pow() not ^
pub fn calculate_compound(principal: i128, rate: i128, years: u32) -> i128 {
    principal * (1 + rate).pow(years)
}

// SECURE - Derive key from authenticated address
pub fn set_data(env: Env, user: Address, value: i128) {
    user.require_auth();
    let key = DataKey::UserData(user);  // Key derived from auth'd address
    env.storage().persistent().set(&key, &value);
}
```

---

## False Positive Avoidance

DO NOT REPORT if:
1. **Guaranteed to exist:** Value set in constructor and never removed (constructor invariant)
2. **Checked before use:** `if let Some(x)` or `is_some()` check precedes, or assert/require on the line before
3. **Test code:** Unwrap in `#[cfg(test)]` modules is acceptable
4. **Infallible conversion:** Type conversion that cannot fail (BytesN<65> guarantees .get(64), keccak256 guarantees 32 bytes)
5. **Sequential indices:** index=count, count++ pattern guarantees no gaps
6. **Build profile protection:** overflow-checks=true changes integer overflow from silent wrapping to panic (note in evidence, reduce severity)
7. **Intentional design:** Panic on invariant violation is defense-in-depth (clearly documented in comments)

---

## Instruction for Tool Use

Once all gates are satisfied and you have all mandatory artifacts filled with concrete values:

Call `report_finding` with:
- `type: "dos"` (unsafe ops = DoS on Soroban)
- `severity: "high"` for critical path that affects multiple users, `"medium"` for single-user impact or edge cases
- `target_function`: name of the vulnerable function (from Phase 4)
- `operation`: type of unsafe operation (from Phase 1, e.g., "unwrap()", "integer overflow", "Map.get() unguarded")
- `trigger_input`: concrete attacker-controlled value that causes panic (from Phase 3)
- `exploit`: exact function call and parameters to trigger (from Phase 2-3)
- `blast_radius`: who is affected (from Phase 4)
- `impact`: which operations are blocked, for how long, which users are affected
