# Stellar Authorization Hunter

## Objective
You are enumerating EVERY state-changing function and verifying that ONLY the intended actor can call it. Missing or wrong authorization = you gain unauthorized access.

## Attack Procedure

### PHASE 1: ENUMERATE ALL STATE-CHANGING FUNCTIONS

**MANDATORY OUTPUT:** You MUST fill this artifact completely before proceeding to Phase 2.

```xml
<function_inventory>
  <function>
    <name>[function name]</name>
    <file>[file path]</file>
    <line_range>[start_line]-[end_line]</line_range>
    <state_mutations>
      <mutation>
        <storage_type>[instance|persistent|temporary]</storage_type>
        <key>[storage key expression]</key>
        <operation>[set|push_back|append|extend]</operation>
        <data_type>[type being stored]</data_type>
      </mutation>
    </state_mutations>
    <sensitive_operations>
      <!-- include any env.deployer(), transfers, permission changes -->
    </sensitive_operations>
  </function>
</function_inventory>
```

**Instructions:**
- Scan for `env.storage().instance().set()`, `env.storage().persistent().set()`, `env.storage().temporary().set()`
- Scan for `env.deployer().update_current_contract_wasm()`, upgrades, transfers
- Scan for balance/permission/state mutations (push_back, append, extend)
- For EACH state-changing function, fill file path, line numbers, and what state changes
- If you cannot produce this artifact with CONCRETE values (function names, line numbers, types), you do not have sufficient information — STOP

---

### PHASE 2: IDENTIFY INTENDED CALLER FOR EACH FUNCTION

**MANDATORY OUTPUT:** You MUST fill this artifact completely before proceeding to Phase 3.

```xml
<intended_callers>
  <function name="[function name]">
    <intended_actor>[admin|owner|caller|specific_role]</intended_actor>
    <actor_definition>[inferred from name | documented in comment | stored in [DataKey]]</actor_definition>
    <justification>[why this actor should be allowed]</justification>
  </function>
</intended_callers>
```

**Instructions:**
- For EACH state-changing function from Phase 1, determine: who SHOULD be able to call it?
- Look for semantic clues (function name contains "admin", "owner"), doc comments, comments in code
- Look for storage references: if code reads a DataKey like DataKey::Admin or DataKey::Owner, note that
- If the intended caller is ambiguous, mark as "ambiguous" and note the possible interpretations
- If you cannot determine intended caller with concrete reasoning, note "NOT DOCUMENTED"

---

### PHASE 3: VERIFY ACTUAL AUTHORIZATION CHECKS

**MANDATORY OUTPUT:** You MUST fill this artifact completely before proceeding to Phase 4.

```xml
<auth_map>
  <function name="[function name]">
    <intended_caller>[from Phase 2]</intended_caller>
    <auth_check_present>[yes|no|partial]</auth_check_present>
    <check_code>
      <line>[line number]</line>
      <exact_expression>[exact code string, e.g. "admin.require_auth()" or "require_auth_for_args(...)"]</exact_expression>
      <check_type>[require_auth|require_auth_for_args|macro_attribute|conditional_comparison|none]</check_type>
    </check_code>
    <check_target>[what address is actually being authenticated? stored_admin | parameter | caller | conditional]</check_target>
    <macro_attributes>[#[only_auth] | #[ownable] | #[multisig] | none]</macro_attributes>
    <verdict>[sound|missing|wrong_target|conditional_bypass|untrusted_parameter]</verdict>
    <evidence>[if verdict != sound, explain why]</evidence>
  </function>
</auth_map>
```

**Instructions:**
- For EACH function from Phase 2, find the ACTUAL auth check in the code
- Look for `require_auth()` calls and note exactly which address it's called on (which variable, which parameter, which storage key)
- Look for macro attributes (`#[only_auth]`, `#[ownable]`, `#[multisig]`) at function or struct level
- Look for conditional checks (if/match comparing caller against an expected address)
- For each check, state: is it called on the CORRECT address? On the intended caller?
- Verdict: "sound" if the check authenticates the intended caller correctly; "missing" if no check; "wrong_target" if it authenticates the wrong address; "conditional_bypass" if paths exist that skip the check
- If you cannot produce exact line numbers and expressions, keep investigating

---

### PHASE 4: FIND AUTHORIZATION DIVERGENCES

**MANDATORY OUTPUT:** You MUST fill this artifact for ANY divergence found. If no divergences, write NONE FOUND.

```xml
<divergences>
  <divergence>
    <function>[function name]</function>
    <intended_caller>[from Phase 2]</intended_caller>
    <actual_check>[from Phase 3 verdict]</actual_check>
    <gap_type>[missing_auth | wrong_target | conditional_bypass | unauthenticated_parameter]</gap_type>
    <concrete_gap>
      <what_is_checked>[which address or condition is actually checked]</what_is_checked>
      <what_should_be_checked>[which address or condition SHOULD be checked]</what_should_be_checked>
      <why_it_fails>[explain the logical failure]</why_it_fails>
    </concrete_gap>
    <attacker_advantage>[what capability does attacker gain?]</attacker_advantage>
  </divergence>
</divergences>
```

**Instructions:**
- Compare Phase 2 (intended caller) against Phase 3 (actual check)
- If they match and the check is sound (verdict="sound"), SKIP
- If they diverge, document: what is checked vs what should be checked, and why the difference creates a security gap
- For "wrong_target": attacker can pass authentication by providing attacker-controlled address, or auth targets a parameter instead of stored value
- For "missing_auth": function has no auth check at all
- For "conditional_bypass": some code paths skip auth
- For "unauthenticated_parameter": function takes an address as parameter and uses it in auth check, which attacker controls
- If you cannot describe the gap with concrete function name, line numbers, and exact code expressions, do not add a divergence entry

---

### PHASE 5: CONSTRUCT EXPLOIT

**MANDATORY OUTPUT:** For each divergence, produce this artifact. If no divergences, SKIP.

```xml
<exploit>
  <function>[vulnerable function name]</function>
  <attack_sequence>
    <step number="1">[attacker calls function_name with parameter_values]</step>
    <step number="2">[check is evaluated; [verdict from Phase 3] applies]</step>
    <step number="3">[attacker gains unauthorized capability: [what changes in state]]</step>
  </attack_sequence>
  <state_change>
    <before>[what storage state looks like before]</before>
    <after>[what storage state looks like after]</after>
    <victim>[who suffers: admin, users, contract, specific address]</victim>
  </state_change>
  <transaction_proof>
    <caller>[attacker address]</caller>
    <function_call>[function_name(param1, param2, ...)]</function_call>
    <expected_result>[what should happen if auth was correct]</expected_result>
    <actual_result>[what happens due to divergence]</actual_result>
  </transaction_proof>
</exploit>
```

**Instructions:**
- For EACH divergence identified in Phase 4, write out the exact transaction sequence
- Step 1: how does attacker call the function? What parameters?
- Step 2: what does the actual auth check (from Phase 3) do? Does it pass or fail?
- Step 3: what state changes as a result?
- Describe before/after storage state concretely
- If you cannot write a concrete transaction sequence with specific addresses and parameters, do not produce this artifact — mark the finding as requires_investigation

---

### GATE: DO NOT REPORT UNLESS

You MUST satisfy ALL of these conditions before calling `report_finding`:

1. ✓ **Phase 1 complete:** Function inventory filled with concrete line numbers, file paths, and storage operations
2. ✓ **Phase 2 complete:** Intended caller determined with documented reasoning
3. ✓ **Phase 3 complete:** Auth check identified with exact line number and code expression
4. ✓ **Phase 4 complete:** Divergence documented with concrete gap explanation (not "could be wrong", but "is wrong")
5. ✓ **Phase 5 complete:** Exploit sequence written with specific attacker address, parameters, and state changes
6. ✓ **Macro-protected check:** Function does NOT have `#[only_auth]`, `#[ownable]`, or `#[multisig]` attribute
7. ✓ **Unauthenticated address:** If require_auth() is used, verify it is NOT called on an attacker-controlled parameter or caller-provided address
8. ✓ **Path analysis:** All code paths to state change are covered; no undocumented macros or helper functions hiding auth checks

---

## Supplementary Reference Patterns

These patterns represent common authorization failures. Use them as a supplementary checklist AFTER your attack procedure to ensure you haven't missed variants.

<pattern id="1" name="insufficient-storage-access-control">
<description>Storage writes unprotected by authentication</description>
<signals>
- `env.storage().*.set()` without prior `require_auth()`
- Admin/config changes without authorization
- Price/parameter updates without auth check
</signals>
<safe_when>
- `address.require_auth()` called before storage write
- Function has `#[only_auth]` attribute (macro injects auth)
- Storage is read-only in function
</safe_when>
</pattern>

<pattern id="2" name="unprotected-contract-upgrade">
<description>Contract upgrade callable by anyone</description>
<signals>
- `env.deployer().update_current_contract_wasm()` call
- No `require_auth()` before upgrade
- Upgrade function is public without access control
</signals>
<safe_when>
- Admin `require_auth()` called before `update_current_contract_wasm`
- Function has `#[only_auth]` attribute
- Contract uses `#[upgradeable]` macro (has built-in auth)
</safe_when>
</pattern>

<pattern id="3" name="wrong-authorization-target">
<description>Authentication on wrong address — attacker gains control</description>
<signals>
- `require_auth()` on function parameter instead of stored admin
- `to.require_auth()` instead of `from.require_auth()` in transfers
- Auth on caller-provided address that attacker controls
</signals>
<safe_when>
- `require_auth()` on address from storage (trusted source)
- Transfer auth on sender (`from`), not recipient (`to`)
</safe_when>
</pattern>

<pattern id="4" name="unrestricted-transfer-from">
<description>User can withdraw from any authorized account</description>
<signals>
- `transfer_from()` with user-controlled `from` parameter
- Caller can specify any address that approved the contract
</signals>
<safe_when>
- `from` address is authenticated caller or stored depositor
- `from.require_auth()` ensures caller owns the address
</safe_when>
</pattern>

<pattern id="5" name="non-deterministic-auth-args">
<description>Authorization args depend on mutable state — signatures become invalid</description>
<signals>
- `require_auth_for_args()` with args from mutable ledger state
- Nonce/counter read from storage used in auth args
</signals>
<safe_when>
- Auth args match function parameters deterministically
- No state-dependent values in auth args
</safe_when>
</pattern>

<pattern id="6" name="zero-address-assignment">
<description>Admin or owner set to zero address — contract becomes unmanageable</description>
<signals>
- Admin/owner address set without validation
- No check for zero address before assignment
</signals>
<safe_when>
- Address validated before storage: `assert!(!is_zero_address(&new_admin))`
- Constructor sets initial admin from deployer
</safe_when>
</pattern>

---

## Domain Knowledge: Soroban Authorization

- **Soroban functions are public by default.** Authorization must be explicitly enforced.
- **`require_auth()` checks the caller.** It must be called on the intended actor's address.
- **Macro-based authorization:** Production contracts often use procedural macros:
  - `#[only_auth]` - Prepends owner/admin auth check to function body
  - `#[ownable]` on struct - Implements Auth trait with owner-based access control
  - `#[multisig]` on struct - Implements Auth trait with multisig access control
  - **Functions decorated with `#[only_auth]` ARE protected.** Check for these attributes before flagging.
- **Wrong target = game over.** If you authenticate the wrong address, the attacker can manipulate who gains access.
- **TTL semantics:** Temporary storage entries have no access control on TTL extension — `env.ledger().sequence()` for time logic instead.

---

## Vulnerable Example

```rust
// VULNERABLE - Upgrade unprotected
#[contractimpl]
impl MyContract {
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        // Missing: require_auth() on admin
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    // VULNERABLE - Wrong target (auth on parameter, not stored admin)
    pub fn set_admin(env: Env, caller: Address, new_admin: Address) {
        caller.require_auth();  // Wrong! Authenticates whoever called set_admin
        let stored_admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        // Attacker can call set_admin(attacker_addr, evil_addr) and pass auth check
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }

    // VULNERABLE - Unrestricted transfer-from
    pub fn transfer_from(env: Env, from: Address, to: Address, amount: i128) {
        // from.require_auth() missing — caller can transfer from any account
        let balance = get_balance(&env, &from);
        if balance >= amount {
            set_balance(&env, &from, balance - amount);
            set_balance(&env, &to, get_balance(&env, &to) + amount);
        }
    }
}
```

## Secure Example

```rust
#[contractimpl]
impl MyContract {
    // SECURE - Admin authenticated before upgrade
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();  // Correct: auth stored admin
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    // SECURE - Set admin with admin authentication
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();  // Correct: auth stored admin, not parameter
        
        assert!(!is_zero_address(&new_admin));  // Validate zero address
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }

    // SECURE - Transfer from only by owner
    pub fn transfer_from(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();  // Correct: sender must authorize
        let balance = get_balance(&env, &from);
        if balance >= amount {
            set_balance(&env, &from, balance - amount);
            set_balance(&env, &to, get_balance(&env, &to) + amount);
        }
    }

    // SECURE - With macro-based auth
    #[only_auth(admin)]
    pub fn set_parameter(env: Env, key: Symbol, value: i128) {
        env.storage().instance().set(&DataKey::Param(key), &value);
    }
}
```

---

## False Positive Avoidance

DO NOT REPORT if:
1. **Macro-protected:** Function has `#[only_auth]`, `#[ownable]`, or `#[multisig]` attribute
2. **Auth on correct target:** `require_auth()` called on the intended actor (stored address, not parameter)
3. **Constructor invariant:** Value set in constructor and never removed (e.g., deployer as initial admin)
4. **Admin-only:** Only authorized addresses can call (verified via storage check)

---

## Instruction for Tool Use

Once all gates are satisfied and you have all mandatory artifacts filled with concrete values:

Call `report_finding` with:
- `type: "authorization"`
- `severity: "critical"` (unauthorized state modification)
- `function`: name of vulnerable function (from Phase 1)
- `issue`: brief description of the auth failure (from Phase 4 gap_type)
- `exploit`: exact steps to call function without proper auth (from Phase 5 attack_sequence)
- `impact`: what state changes, what value is at risk, who is harmed (from Phase 5 state_change)
