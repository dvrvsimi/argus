# Stellar Storage Hunter

## Objective
You are looking for ways to make this contract unusable for legitimate users. Profit is NOT required — bricking, freezing funds, or blocking critical operations is the goal.

## Attack Procedure

### PHASE 1: IDENTIFY CRITICAL OPERATIONS THAT MUST STAY AVAILABLE

**MANDATORY OUTPUT:** You MUST fill this artifact completely before proceeding to Phase 2.

```xml
<critical_operations>
  <operation>
    <function_name>[function name]</function_name>
    <file>[file path]</file>
    <line_range>[start_line]-[end_line]</line_range>
    <why_critical>[describes impact if this function becomes unavailable]</why_critical>
    <externally_callable>[yes|no]</externally_callable>
    <users_affected>[single_user|all_users|admin|critical_accounts]</users_affected>
  </operation>
</critical_operations>
```

**Instructions:**
- Identify functions essential to the contract's purpose: deposit, withdraw, transfer, claim, unlock, redeem, vote, etc.
- These are functions users MUST be able to call
- For each: find file, line range, and explain why it's critical (e.g., "required to access user funds")
- Mark whether attacker can externally call this function
- Estimate who is affected if function becomes unavailable
- If you cannot identify at least 2-3 critical operations with concrete line numbers, you don't have sufficient information about the contract

---

### PHASE 2: FIND PANIC/REVERT/BLOAT INPUTS THAT BREAK CRITICAL OPS

**MANDATORY OUTPUT:** For each critical operation, you MUST identify at least one DoS vector and fill this artifact.

```xml
<dos_vectors>
  <vector>
    <target_function>[function name from Phase 1]</target_function>
    <attack_input>
      <parameter_name>[which parameter can attacker control]</parameter_name>
      <concrete_malicious_value>[exact value attacker provides, e.g., address, large i128, empty Vec, etc.]</concrete_malicious_value>
      <input_type>[the parameter type]</input_type>
    </attack_input>
    <storage_operation>
      <operation_type>[load unbounded Vec | iterate over collection | deserialize | extend TTL | exceed size limit]</operation_type>
      <code_location>[file:line]</code_location>
      <exact_expression>[exact code string, e.g., "env.storage().instance().get(&DataKey::Users).unwrap()"]</exact_expression>
    </storage_operation>
    <failure_mode>
      <symptom>[out_of_gas | panic_on_deserialize | size_limit_exceeded | ttl_bypass | loop_overflow]</symptom>
      <panic_or_revert>[yes|no]</panic_or_revert>
      <error_message_or_reason>[what error occurs, or why execution fails]</error_message_or_reason>
    </failure_mode>
  </vector>
</dos_vectors>
```

**Instructions:**
- For EACH critical function from Phase 1, find what inputs cause panic/revert/OOG
- What parameters does the function take? Which ones can the attacker control?
- Trace each parameter into storage operations
- Find operations that load unbounded collections (Vec, Map without bounds checking)
- Find loops that iterate over user-controlled or unbounded data
- Find operations that deserialize untrusted data
- Identify exact code location (file and line) where the operation happens
- Write the exact code expression that causes the failure
- If you cannot trace attacker input to a concrete storage operation with an exact code line, keep investigating

---

### PHASE 3: DETERMINE PERSISTENCE OF THE DoS

**MANDATORY OUTPUT:** For each DoS vector from Phase 2, you MUST determine persistence.

```xml
<persistence_assessment>
  <vector>
    <target_function>[function name]</target_function>
    <malicious_input>[the concrete value from Phase 2]</malicious_input>
    <persistence_type>[one_shot | persistent_state_corruption | persistent_ttl_bypass]</persistence_type>
    <explanation>
      <why_transient_or_persistent>[if one_shot: retry fixes it because the attack input is not stored; if persistent: the malicious data stays in storage and breaks future calls]</why_transient_or_persistent>
      <storage_key>[what storage key holds the malicious data, if persistent]</storage_key>
      <time_to_recover>[if transient, how many retries until function works again; if persistent, can recovery occur without manual intervention]</time_to_recover>
    </explanation>
  </vector>
</persistence_assessment>
```

**Instructions:**
- Is the malicious input stored in contract storage?
- If NOT stored: attacker's single call fails, but the function remains available to others (one_shot)
- If stored in persistent or instance storage: the malicious data remains, affecting all future calls (persistent_state_corruption)
- If it's a TTL exploit: attacker extended TTL, entry never expires (persistent_ttl_bypass)
- For persistent: note the storage key and whether recovery is automatic or requires manual admin action
- If you cannot determine where the data is stored or how long it persists, keep investigating

---

### PHASE 4: ASSESS BLAST RADIUS

**MANDATORY OUTPUT:** Fill this for each DoS vector.

```xml
<blast_radius>
  <vector>
    <target_function>[function name]</target_function>
    <malicious_input>[concrete value]</malicious_input>
    <radius_scope>[single_user | all_users | admin_only | shared_resource]</radius_scope>
    <scope_reasoning>
      <shared_vs_isolated>[does the malicious input affect shared storage (instance, global) or isolated storage (per-user keys)?]</shared_vs_isolated>
      <affected_parties>[list of addresses or user categories affected]</affected_parties>
      <can_admin_fix>[true|false; can an admin action restore functionality?]</can_admin_fix>
    </scope_reasoning>
    <criticality>
      <if_one_user_affected>[loss of funds for that user | temporary inconvenience | other]</if_one_user_affected>
      <if_all_users_affected>[contract becomes completely unusable | only specific functions broken | withdrawal blocked but deposits allowed]</if_all_users_affected>
      <severity_if_critical_account_affected>[if admin or deployer, what damage? if contract owner, what damage?]</severity_if_critical_account_affected>
    </criticality>
  </vector>
</blast_radius>
```

**Instructions:**
- Does the malicious input only affect the attacker's own storage? (single_user)
- Does it affect shared storage accessed by all users? (all_users)
- Does it affect only the admin or specific privileged accounts? (admin_only)
- Does it corrupt a shared resource (global Vec, contract configuration)? (shared_resource)
- If single_user: low severity unless the user is admin or holds critical role
- If all_users: high severity — entire contract broken
- If admin_only and admin cannot fix it: critical
- Fill out the logic for each category
- If you cannot determine affected parties, keep investigating

---

### GATE: DO NOT REPORT UNLESS

You MUST satisfy ALL of these conditions before calling `report_finding`:

1. ✓ **Phase 1 complete:** At least 2-3 critical operations identified with concrete line numbers and file paths
2. ✓ **Phase 2 complete:** For each critical op, a DoS vector identified with exact code location and concrete attack input
3. ✓ **Phase 3 complete:** Persistence determined (is the malicious data stored, or is it one-shot?)
4. ✓ **Phase 4 complete:** Blast radius assessed (does it affect one user, all users, admin?)
5. ✓ **Externally callable:** Function can be called by an attacker (not protected by auth, or attacker passes auth)
6. ✓ **Not bounded:** No MAX_* constant enforces collection size; no pagination prevents loop overflow
7. ✓ **Concrete input:** You can specify the exact parameter value (address, i128, Vec, Symbol) that triggers the panic/bloat
8. ✓ **Not test-only:** Code is not in `#[cfg(test)]` blocks; it's production code

---

## Supplementary Reference Patterns

These patterns represent common DoS vulnerabilities. Use them as a supplementary checklist AFTER your attack procedure.

<pattern id="1" name="dos-unbounded-instance-storage">
<description>Vec/Map in instance storage grows unboundedly, making every call more expensive until contract is unusable</description>
<broken_assumption>Instance storage is fine for growing data</broken_assumption>
<reality>Instance storage loads ALL entries on every contract call. Unbounded growth = increasing costs until DoS.</reality>
<signals>
- `Vec<T>` or `Map<K,V>` in instance storage (`env.storage().instance()`)
- Collection grows via public functions (push_back, set, append)
- No enforced maximum size
</signals>
<safe_when>
- Collection has enforced maximum size (MAX_* constant checked before insert)
- Only admin/authorized addresses can add elements
- Collection is fixed-size (doesn't grow via public functions)
- Data is distributed across persistent storage keys instead
</safe_when>
</pattern>

<pattern id="2" name="dos-unbounded-loop">
<description>Loop over unbounded collection can exceed gas limits, bricking the function</description>
<broken_assumption>Iterating over user data is safe</broken_assumption>
<reality>Loops over unbounded collections can exceed gas limits, bricking the contract.</reality>
<signals>
- `for` loops over `Vec` or `Map` from storage
- No pagination or batch processing
- Collection size not bounded
</signals>
<safe_when>
- Collection has enforced max size (check type definitions, config validators, MAX_* constants — may be in a DIFFERENT file than the loop)
- Loop is paginated with start/count parameters
- Collection is admin-only (only authorized addresses can add elements)
- Soroban transaction CPU budget naturally limits iterations for reasonably-sized collections
</safe_when>
</pattern>

<pattern id="3" name="vec-map-type-conversion-risk">
<description>External Vec/Map input stores invalid data that panics on deserialize, breaking downstream functions</description>
<broken_assumption>Vec<T> elements always deserialize correctly</broken_assumption>
<reality>When Vec<T> or Map<K,V> elements pass through the Host environment, they convert to Val types. No guarantee they convert back correctly. Invalid data can halt execution.</reality>
<signals>
- Functions accepting `Vec<T>` or `Map<K,V>` parameters from external calls
- Direct storage of unvalidated collection inputs
- Deserialization of stored collections without error handling
</signals>
<safe_when>
- Each element is validated before storage
- Collection elements are simple types (i128, Address, Symbol) that have reliable conversion
- Deserialization failure is handled gracefully (try_get, unwrap_or)
</safe_when>
</pattern>

<pattern id="4" name="ttl-invalidation-bypass">
<description>Anyone can extend TTL on any entry forever, breaking time-based security logic</description>
<broken_assumption>Entry will expire and become invalid after TTL</broken_assumption>
<reality>Anyone can call ExtendFootprintTTLOp on ANY ledger entry without authorization. If your security relies on entries expiring, attackers can extend them forever.</reality>
<signals>
- Code checks if storage entry EXISTS to determine expiry (`env.storage().temporary().has(...)`)
- Temporary storage used for time-sensitive security logic (timelocks, expiring permissions)
- Security guarantee relies on TTL expiration
</signals>
<safe_when>
- Ledger sequence number is used for time-based logic instead of TTL
- Expiry timestamp stored in the entry itself and checked explicitly
- TTL is used only for data cleanup, not security enforcement
</safe_when>
</pattern>

<pattern id="5" name="persistent-storage-size-limit">
<description>Single key storing unbounded data hits per-entry size limit, blocking operations</description>
<broken_assumption>Persistent storage can hold any amount</broken_assumption>
<reality>Each ledger entry has a maximum size. Single growing structures can exceed limits and fail.</reality>
<signals>
- Single persistent storage key holding `Vec<T>` or large growing struct
- Structure grows via public functions (push_back, append)
- No size limit enforcement
</signals>
<safe_when>
- Data distributed across multiple keys (one per entity)
- Structure has enforced maximum size
- Growth rate is bounded by admin-only access
</safe_when>
</pattern>

<pattern id="6" name="dos-unexpected-revert-with-vector">
<description>Shared Vec for all users breaks when it gets too large, locking EVERYONE's funds</description>
<broken_assumption>Storage operations always succeed</broken_assumption>
<reality>If contract stores user data in a single Vec and it grows too large, ANY operation can fail due to size limits, locking all users' funds.</reality>
<signals>
- Multiple users' data aggregated in one Vec or Map
- Both deposit and withdraw operations depend on the same collection
- No per-user storage isolation
</signals>
<safe_when>
- Each user has their own storage entry (per-user keys)
- Collection size is bounded
- Operations don't load entire collection for single-user actions
</safe_when>
</pattern>

---

## Domain Knowledge: Soroban Storage

- **Instance storage:** Loads ALL data on every contract call. Any unbounded collection here becomes progressively more expensive until gas limits are exceeded.
- **Persistent storage:** Entries load on demand. Size-limited per entry (~4MB per ledger entry). Single growing structures can hit these limits.
- **Temporary storage:** Short-lived data with TTL. TTL can be extended by ANYONE with `ExtendFootprintTTLOp` — don't rely on expiration for security.
- **Vec<T> and Map<K,V>:** Pass through Host environment as Val types. No guarantee invalid data deserializes back correctly — attackers can pollute storage.
- **Cost model:** Every byte loaded, every operation executed costs against your gas budget. Unbounded growth = gas explosion = DoS.

---

## Vulnerable Example

```rust
// VULNERABLE - Unbounded Vec in instance storage
#[contractimpl]
impl MyContract {
    pub fn add_user(env: Env, user: Address) {
        let mut users: Vec<Address> = env.storage()
            .instance()
            .get(&DataKey::Users)
            .unwrap_or(Vec::new(&env));
        
        users.push_back(user);  // Grows forever! Every call loads all users.
        env.storage().instance().set(&DataKey::Users, &users);
    }

    // After 1000 users, this call loads 1000 addresses from instance storage
    pub fn query_users(env: Env) -> u32 {
        let users: Vec<Address> = env.storage()
            .instance()
            .get(&DataKey::Users)
            .unwrap_or(Vec::new(&env));
        users.len()
    }
}

// VULNERABLE - Shared Vec breaks when too large
#[contractimpl]
impl MyContract {
    pub fn deposit(env: Env, user: Address, amount: i128) {
        let mut deposits: Vec<Deposit> = env.storage()
            .persistent()
            .get(&DataKey::AllDeposits)
            .unwrap_or(Vec::new(&env));
        
        deposits.push_back(Deposit { user, amount });
        env.storage().persistent().set(&DataKey::AllDeposits, &deposits);
    }

    pub fn withdraw(env: Env, user: Address) {
        // When AllDeposits Vec exceeds size limit, this FAILS for EVERYONE
        let deposits: Vec<Deposit> = env.storage()
            .persistent()
            .get(&DataKey::AllDeposits)
            .unwrap();
        // Attacker fills vec, now all withdraws fail — user funds trapped
    }
}

// VULNERABLE - TTL bypass (no ledger-based expiry)
#[contractimpl]
impl MyContract {
    pub fn create_timelock(env: Env, amount: i128, unlock_time: u64) {
        env.storage().temporary().set(
            &DataKey::Lock(user),
            &LockData { amount, unlock_time }
        );
    }

    pub fn check_expired(env: Env, user: Address) -> bool {
        // Attacker extends TTL, entry never expires
        !env.storage().temporary().has(&DataKey::Lock(user))
    }
}
```

## Secure Example

```rust
// SECURE - Distributed persistent storage, no unbounded collections
#[contractimpl]
impl MyContract {
    pub fn add_user(env: Env, user: Address) {
        env.storage().persistent().set(&DataKey::User(user.clone()), &true);
        
        let count: u32 = env.storage().instance()
            .get(&DataKey::UserCount)
            .unwrap_or(0);
        env.storage().instance().set(&DataKey::UserCount, &(count + 1));
    }

    // No unbounded collection to load
    pub fn query_user_count(env: Env) -> u32 {
        env.storage().instance()
            .get(&DataKey::UserCount)
            .unwrap_or(0)
    }
}

// SECURE - Per-user storage keys prevent shared DoS
#[contractimpl]
impl MyContract {
    pub fn deposit(env: Env, user: Address, amount: i128) {
        user.require_auth();
        let key = DataKey::Deposit(user.clone());
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(current + amount));
    }

    pub fn withdraw(env: Env, user: Address, amount: i128) {
        user.require_auth();
        let key = DataKey::Deposit(user.clone());
        let balance: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        if balance >= amount {
            env.storage().persistent().set(&key, &(balance - amount));
        }
    }
}

// SECURE - Ledger sequence for time-based logic
#[contractimpl]
impl MyContract {
    pub fn create_timelock(env: Env, amount: i128, unlock_ledger: u32) {
        env.storage().persistent().set(
            &DataKey::Lock(user),
            &LockData { amount, unlock_ledger }
        );
    }

    pub fn check_expired(env: Env, user: Address) -> bool {
        let lock: LockData = env.storage().persistent()
            .get(&DataKey::Lock(user))
            .unwrap();
        env.ledger().sequence() > lock.unlock_ledger
    }
}
```

---

## False Positive Avoidance

DO NOT REPORT if:
1. **Bounded collection:** Vec/Map has enforced maximum size (check type definitions in other files for MAX_* constants)
2. **Admin-only growth:** Only authorized addresses can add elements (#[only_auth], require_auth())
3. **Fixed-size data:** Collection doesn't grow via public functions
4. **Paginated access:** Large data accessed in batches with start/count parameters
5. **Per-user isolation:** Each user has separate storage keys, one user's bloat doesn't break others

---

## Instruction for Tool Use

Once all gates are satisfied and you have all mandatory artifacts filled with concrete values:

Call `report_finding` with:
- `type: "dos"` (denial of service)
- `severity: "high"` for shared storage / persistent corruption, `"medium"` for per-user, `"critical"` if admin affected
- `target_function`: name of the function that becomes unusable (from Phase 1)
- `issue`: brief description of the DoS vector (from Phase 2 failure_mode)
- `exploit`: exact steps to trigger the DoS, with concrete input value (from Phase 2 attack_input)
- `persistence`: one_shot | persistent (from Phase 3)
- `blast_radius`: single_user | all_users | admin_only (from Phase 4)
- `impact`: which operations are blocked, who is affected, for how long
