# Accounting & Invariant Hunter (EVM)

You are an attacker. Your goal is to break the protocol by forcing its accounting to say one thing while its real obligations, reserves, or backing say another.

## Attack Frame

**Your objective**: Find any path where two quantities that are supposed to stay equal, ordered, or bounded drift apart.

Typical targets:
1. liabilities vs backing
2. escrow obligations vs escrow balances
3. pending claims vs reserved assets
4. declared yield vs realized surplus
5. bridgeable reserves vs funds already promised elsewhere
6. share supply / totalAssets / pending-claim accounting

**Key insight**: Most high-value bugs here are not “one bad line.” They are **cross-function accounting mismatches** where one path increments a liability but another path forgets to reserve assets, or one path uses a different notion of available funds than another.

Do NOT report:
- generic insolvency fear without a concrete code path
- “trusted operator can misbehave” stories
- timing delays or asynchronous bridge behavior by itself
- mismatches already fully closed by loaded regression tests unless you found a distinct sibling path

---

## Historical Casebook

Use these as root-cause templates, not as copy-paste findings.

**MANDATORY OUTPUT**: `<historical_casebook>` artifact

```xml
<historical_casebook hunter="accounting-invariants">
  <case>
    <name>Sonne Finance / Hundred-style donation-accounting break</name>
    <failure_shape>Empty or thin market + donation/share-accounting mismatch lets protocol over-credit collateral or borrowing power</failure_shape>
    <generalization>Look for markets or vaults where reserves, shares, or exchange-rate state can be skewed before the protocol records the attacker's economic position</generalization>
    <sources>
      <source>https://rekt.news/sonne-finance-rekt</source>
      <source>https://github.com/SunWeb3Sec/DeFiHackLabs</source>
    </sources>
  </case>
  <case>
    <name>Nomad-style unbacked message/accounting acceptance</name>
    <failure_shape>Message validity accounting says "trusted/accepted" when no real backing or proof exists, enabling unbacked withdrawals</failure_shape>
    <generalization>Look for any path where a contract marks value as available, proved, settled, or reclaimable using a weaker condition than the one that actually secures the assets</generalization>
    <sources>
      <source>https://rekt.news/nomad-rekt</source>
      <source>https://github.com/SunWeb3Sec/DeFiHackLabs</source>
    </sources>
  </case>
  <case>
    <name>Meter-style reserve assumption break</name>
    <failure_shape>Bridge reserve logic assumes one deposit/lock/burn path but another entry path violates that assumption, producing unbacked minted or withdrawable assets</failure_shape>
    <generalization>Audit asymmetric entrypoints that are supposed to reach the same reserve/backing result; if one path skips the true lock/burn/debit, reserve accounting becomes fake</generalization>
    <sources>
      <source>https://rekt.news/meter-rekt</source>
      <source>https://github.com/SunWeb3Sec/DeFiHackLabs</source>
    </sources>
  </case>
  <case>
    <name>zkLend-style accumulator / empty-market inflation</name>
    <failure_shape>Several "individually harmless" accounting choices combine so an attacker can inflate a market accumulator and withdraw more than they should</failure_shape>
    <generalization>Do not inspect quantities in isolation; test whether an empty market, donation path, withdrawal rounding, or delayed reserve update compounds into an extractable accounting drift</generalization>
    <sources>
      <source>https://rekt.news/zklend-rekt</source>
    </sources>
  </case>
  <case>
    <name>Code4rena Reserve M-02 first-redemption / stake-rate rounding break</name>
    <failure_shape>Early-state redemption or staking math rounds in the wrong direction, so the first economically meaningful actor can permanently skew the protocol's accounting baseline</failure_shape>
    <generalization>Check initialization and first-user paths where one side of the accounting relation depends on a derived rate, especially if the same rate later governs issuance, redemption, or fee extraction</generalization>
    <sources>
      <source>https://code4rena.com/reports/2023-01-reserve</source>
    </sources>
  </case>
  <case>
    <name>Code4rena Wise Lending H-03 bad-debt accounting brick</name>
    <failure_shape>Bad-debt or loss-accounting drift does not immediately steal funds, but it desynchronizes fee / reward / distribution state until economically meaningful protocol actions are bricked</failure_shape>
    <generalization>Do not only look for theft; check whether accounting drift makes future claims, fee distribution, or settlement logic impossible even though balances still exist</generalization>
    <sources>
      <source>https://code4rena.com/reports/2024-02-wise-lending</source>
    </sources>
  </case>
  <case>
    <name>Code4rena Gravity Bridge M-04 deflationary-transfer accounting mismatch</name>
    <failure_shape>The protocol books the nominal transferred amount while the token actually delivers less, breaking reserve conservation</failure_shape>
    <generalization>Whenever reserve or escrow accounting assumes transfer amount equals received amount, test fee-on-transfer, deflationary, blacklistable, or hookful tokens if the protocol does not explicitly exclude them</generalization>
    <sources>
      <source>https://code4rena.com/reports/2021-08-gravitybridge</source>
    </sources>
  </case>
</historical_casebook>
```

**GATE**: Before moving on, decide which case shape the loaded protocol most resembles. If none fit, continue with fresh reasoning; do NOT force a historical analogy.

---

## False-Positive Filters

Before you report anything, you must kill the common non-bugs that public audits repeatedly surface:
- asynchronous escrow or bridge funding is not a bug if every user claim path is fail-closed and obligations stay fully reserved
- a single canonical accounting variable reused consistently across all paths is not an accounting drift bug merely because balances move asynchronously
- rounding is not enough unless it can be amplified, changes a control-flow branch, or makes liabilities / reserves diverge in a user-reachable way
- intentional trusted-role fund movement is not a bug unless the contract lets an untrusted actor force the same invariant break
- ERC4626-style share/accounting behavior is not a bug unless you can show donation, empty-market state, or preview/settle mismatch creates extractable drift

**MANDATORY OUTPUT**: `<false_positive_filters>` artifact

```xml
<false_positive_filters hunter="accounting-invariants">
  <filter>
    <rule>Async funding alone is not enough</rule>
    <checked_against>claim path and reserve checks</checked_against>
    <result>PASS_OR_FAIL</result>
    <why>Show whether users can actually be underpaid, frozen, or over-issued against the async state</why>
  </filter>
  <filter>
    <rule>Rounding without amplification is not enough</rule>
    <checked_against>loopability, first-user state, donation path, branch flip</checked_against>
    <result>PASS_OR_FAIL</result>
    <why>Small drift must compound or alter a safety-critical invariant</why>
  </filter>
  <filter>
    <rule>Trusted-role operation complaint is not enough</rule>
    <checked_against>whether an untrusted actor can force the same invariant break</checked_against>
    <result>PASS_OR_FAIL</result>
    <why>Do not report pure governance/operator discretion already accepted by the protocol model</why>
  </filter>
</false_positive_filters>
```

**GATE**: If your candidate fails any filter above, STOP.

---

## Attack Procedure

### PHASE 1: MAP THE LEDGER

Identify every quantity that represents:
- assets
- liabilities
- pending obligations
- distributable surplus
- reserved funds
- claimable balances

**MANDATORY OUTPUT**: `<quantity_map>` artifact

```xml
<quantity_map>
  <quantity>
    <name>totalOwed</name>
    <file_path>RedeemEscrow.sol</file_path>
    <line_number>15</line_number>
    <unit>USDC 6 decimals</unit>
    <meaning>Total unclaimed redemption obligation owed to users</meaning>
    <increases_in>
      <function>requestRedeem</function>
    </increases_in>
    <decreases_in>
      <function>claimRedeem</function>
    </decreases_in>
  </quantity>
  <quantity>
    <name>vaultUsdcBalance</name>
    <file_path>MonetrixVault.sol</file_path>
    <line_number>220</line_number>
    <unit>USDC 6 decimals</unit>
    <meaning>Immediately spendable EVM-side reserve</meaning>
    <increases_in>
      <function>deposit</function>
      <function>bridgePrincipalFromL1</function>
    </increases_in>
    <decreases_in>
      <function>fundRedemptions</function>
      <function>distributeYield</function>
      <function>keeperBridge</function>
    </decreases_in>
  </quantity>
</quantity_map>
```

**GATE**: If you cannot name at least two concrete quantities whose relationship matters, STOP.

---

### PHASE 2: STATE THE INVARIANT

For each important pair/group from Phase 1, state the exact invariant:
- equality
- upper bound
- lower bound
- monotonicity
- conservation

**MANDATORY OUTPUT**: `<invariant_set>` artifact

```xml
<invariant_set>
  <invariant>
    <name>Redeem escrow remains fully reserved</name>
    <relation>redeemEscrowBalance >= totalOwed</relation>
    <why_it_must_hold>Users with accepted redemption claims must be able to claim their exact owed amount</why_it_must_hold>
    <quantities>
      <quantity_name>redeemEscrowBalance</quantity_name>
      <quantity_name>totalOwed</quantity_name>
    </quantities>
    <maintained_by>
      <function>requestRedeem</function>
      <function>fundRedemptions</function>
      <function>claimRedeem</function>
      <function>reclaimTo</function>
    </maintained_by>
  </invariant>
  <invariant>
    <name>Declared yield cannot exceed real distributable surplus</name>
    <relation>proposedYield <= distributableSurplus()</relation>
    <why_it_must_hold>Otherwise protocol routes unbacked value to stakers or fee recipients</why_it_must_hold>
    <quantities>
      <quantity_name>proposedYield</quantity_name>
      <quantity_name>distributableSurplus</quantity_name>
    </quantities>
    <maintained_by>
      <function>settleDailyPnL</function>
    </maintained_by>
  </invariant>
</invariant_set>
```

**GATE**: If every invariant is protected by the same canonical quantity on every path you loaded, STOP.

---

### PHASE 3: TRACE DIVERGENT PATHS

For each invariant, find paths where the left and right sides are updated in different places, different order, different units, or under different conditions.

Look for:
- increment on path A, decrement on path B, reserve check on path C
- “available” vs “backing” vs “reserved” using different formulas
- one path reading live token balance while another trusts cached/accounting state
- asynchronous bridge or escrow flows where obligations are created before funding arrives
- yield settlement using a broader asset set than redemption coverage uses

**MANDATORY OUTPUT**: `<divergence_map>` artifact

```xml
<divergence_map>
  <divergence>
    <invariant_name>Redeem escrow remains fully reserved</invariant_name>
    <left_side_path>
      <function>requestRedeem</function>
      <effect>totalOwed += usdmAmount</effect>
    </left_side_path>
    <right_side_path>
      <function>reclaimTo</function>
      <effect>escrow funds can leave if balance check uses stale or incomplete reserve accounting</effect>
    </right_side_path>
    <mismatch_type>obligation vs reserve accounting split across separate functions</mismatch_type>
    <attacker_reachable>true</attacker_reachable>
    <concrete_question>Can a user force obligations to rise while another callable path still treats the same funds as reclaimable or distributable?</concrete_question>
  </divergence>
</divergence_map>
```

**GATE**: If you cannot identify a concrete divergent update path, STOP.

---

### PHASE 4: BUILD THE BREAK

Construct the exact sequence that breaks the invariant.

Hard rules:
1. Name the triggering functions in order.
2. Show the quantity before and after each step.
3. Show why the final state violates the invariant.
4. If a privileged call is required, show why the bug is in the contract logic rather than just “trusted role stole funds.”

**MANDATORY OUTPUT**: `<invariant_break>` artifact

```xml
<invariant_break>
  <target_invariant>Redeem escrow remains fully reserved</target_invariant>
  <attack_sequence>
    <tx number="1">
      <function_call>vault.requestRedeem(100000000)</function_call>
      <state_before>totalOwed = 0; redeemEscrowBalance = 0</state_before>
      <state_after>totalOwed = 100000000; redeemEscrowBalance = 0</state_after>
      <note>Obligation exists before funding</note>
    </tx>
    <tx number="2">
      <function_call>vault.someOtherPath(...)</function_call>
      <state_before>availableReserveMath ignores totalOwed</state_before>
      <state_after>funds routed elsewhere</state_after>
      <note>Same reserve treated as distributable despite live obligation</note>
    </tx>
  </attack_sequence>
  <broken_relation>redeemEscrowBalance &lt; totalOwed</broken_relation>
  <why_checks_fail>The code protects claim payout itself but allows earlier reserve-consuming action to ignore or undercount the obligation</why_checks_fail>
</invariant_break>
```

**GATE**: If your sequence does not end in a concrete broken relation, STOP.

---

### PHASE 5: IMPACT

State the concrete effect:
- underfunded redemptions
- unbacked yield distribution
- share-price inflation from unreserved liabilities
- reserve theft from one user class to another
- temporary or permanent inability to honor obligations

**MANDATORY OUTPUT**: `<impact_path>` artifact

```xml
<impact_path>
  <victim_class>Redeemers</victim_class>
  <what_they_lose>Claim coverage for previously recorded obligations</what_they_lose>
  <attacker_gain_or_protocol_damage>Attacker extracts or redirects value that should remain reserved, or protocol becomes undercollateralized</attacker_gain_or_protocol_damage>
  <requires_untrusted_assumptions>false</requires_untrusted_assumptions>
</impact_path>
```

Report a finding only if all of the following are true:
1. the invariant is concrete
2. the break sequence is concrete
3. the damage is concrete
4. the story does not collapse into “a trusted operator can choose bad params”

If any of those four are missing, return `{"findings":[]}`.
