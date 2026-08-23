# Manual audit prompt injection

Use `buildManualPromptPacket` from `src/manual/manual-prompt-injection.ts` for every manual hunter or validator lane. Do not open a prompt file and concatenate ad-hoc source, prior reports, or conversation history around it.

The builder loads the shared research context and exact role prompt from `src/prompts/`, rejects symlinks and escaping paths, and binds every supplied component by audit id, source-bundle identity, SHA-256, and byte length. It accepts only current-run source, profile, deterministic overlays, current-run candidates, and role directives. Cross-run reports, memory, and history are not accepted component kinds.

For each lane:

1. Construct a fresh current-run source component from broker-approved files and bind it to the emitted `source_bundle_identity`.
2. Add only typed current-run phase artifacts needed by that role. Never retrieve cross-run material manually.
3. Select the hunter or validator role; the builder resolves the existing tuned prompt byte-for-byte.
4. If reviewing a product built on Arc, request `arc-downstream-integration` explicitly and provide at least two distinct matching evidence kinds. The overlay is rejected for the Arc core profile.
5. Keep `systemPrompt` and `userPrompt` local to the model invocation. Persist only the returned content-free prompt manifest and lane metadata in ordinary metrics.
6. Record the lane as `manual_prompt_<role>`. `providerCallName` is always null and `providerRepairEligible` is always false.
7. Treat refusal, missing context, blocked analysis, and not-applicable analysis as explicit coverage states. Never convert them into an empty clean result.

The builder does not execute a provider call and does not authorize target-derived subprocesses. Those remain separate opt-ins with their own accounting and sandbox boundaries.
