import { mkdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const BASE_PROCESS_ENV = [
  // Executable and platform discovery.
  'PATH', 'PATHEXT', 'SystemRoot', 'WINDIR', 'COMSPEC',
  // Locale, terminal behavior, and scratch space.
  'LANG', 'LANGUAGE', 'LC_ALL', 'LC_CTYPE', 'TZ',
  'TERM', 'COLORTERM', 'NO_COLOR', 'FORCE_COLOR', 'CI',
  'TMPDIR', 'TMP', 'TEMP',
  // Custom certificate stores are needed in some managed build environments.
  'SSL_CERT_FILE', 'SSL_CERT_DIR', 'NODE_EXTRA_CA_CERTS',
] as const;

const TARGET_TOOL_ENV = [
  // Native compiler/linker selection and flags.
  'CC', 'CXX', 'CPP', 'AR', 'AS', 'LD', 'NM', 'RANLIB', 'STRIP',
  'OBJCOPY', 'OBJDUMP', 'CFLAGS', 'CXXFLAGS', 'CPPFLAGS', 'LDFLAGS',
  'PKG_CONFIG', 'PKG_CONFIG_PATH',
  // Solidity/Foundry. SOLC_PATH and FOUNDRY_DIR are deliberately NOT
  // inherited: SOLC_PATH is honored by crytic-compile as the compiler binary
  // (host- or target-controlled path), and FOUNDRY_DIR roots ~/.foundry,
  // which includes keystores (wallets). The execution context redirects
  // FOUNDRY_DIR per-audit; solc resolves via PATH.
  'SOLC', 'SOLC_VERSION', 'FOUNDRY_PROFILE',
  'DAPP_REMAPPINGS',
  // Rust/Cargo.
  'RUSTC', 'RUSTDOC', 'RUSTFLAGS', 'RUSTDOCFLAGS', 'RUSTUP_HOME',
  'RUSTUP_TOOLCHAIN', 'CARGO_HOME', 'CARGO_TARGET_DIR', 'CARGO_BUILD_TARGET',
  'CARGO_ENCODED_RUSTFLAGS',
  // Node package-manager/toolchain discovery.
  'NVM_DIR', 'COREPACK_HOME', 'PNPM_HOME', 'YARN_CACHE_FOLDER',
  // Other compiler toolchains supported by repository test commands.
  'JAVA_HOME', 'GOROOT', 'GOPATH', 'GOCACHE', 'GOMODCACHE',
] as const;

const CODEX_PROCESS_ENV = [
  ...BASE_PROCESS_ENV,
  // Codex needs a home/config root to locate its own isolated CLI login.
  'HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH',
  // Preserve the CLI's configuration/auth-file location, but never forward
  // bearer credentials such as CODEX_API_KEY, CODEX_ACCESS_TOKEN, or
  // OPENAI_API_KEY to the subprocess.
  'CODEX_HOME', 'XDG_CONFIG_HOME',
] as const;

function pickEnvironment(
  names: readonly string[],
  source: NodeJS.ProcessEnv,
): NodeJS.ProcessEnv {
  const result: NodeJS.ProcessEnv = {};
  for (const name of names) {
    const value = source[name];
    if (value !== undefined) result[name] = value;
  }
  return result;
}

let warnedSharedHome = false;

function isolatedTargetHome(): string {
  // Roadmap §3.1: audit paths should run under a TargetExecutionContext whose
  // mkdtemp home replaces this shared, predictable per-UID home. The fallback
  // remains for standalone/test callers, but it is loud so a real audit path
  // that misses the context is visible instead of silently less isolated.
  if (!warnedSharedHome) {
    warnedSharedHome = true;
    console.error(
      '[argus] WARNING: target subprocess environment requested without an audit execution context; ' +
      'falling back to the shared per-UID isolated home (roadmap §3.1). Expected only for standalone/test callers.',
    );
  }
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'user';
  const path = join(tmpdir(), `argus-target-home-${uid}`);
  mkdirSync(path, { recursive: true, mode: 0o700 });
  return path;
}

// ─── Override rejection (roadmap §3.2) ──────────────────────────────────────
// Overrides are trusted Argus inputs, but they must not reposition the
// process home/PATH/config roots, inject dynamic-loader or agent state, or
// smuggle credentials/unrelated RPC endpoints into the target environment.
// The one sanctioned RPC channel is RPC_URL (see TargetExecutionContext).

const FORBIDDEN_OVERRIDE_EXACT = new Set([
  // Home, executable discovery, and scratch-space roots.
  'HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH',
  'PATH', 'PATHEXT', 'TMPDIR', 'TMP', 'TEMP',
  'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME',
  // Tool configuration roots (redirected per-audit by the execution context).
  'CARGO_HOME', 'CARGO_TARGET_DIR', 'RUSTUP_HOME', 'FOUNDRY_DIR',
  // Compiler/binary selection that would let an override (or inherited host
  // state) substitute a target-controlled executable. SOLC_PATH is honored
  // by crytic-compile as the compiler binary; solc must resolve via PATH.
  'SOLC_PATH',
  // Rust flag channels: `-C linker=` (and friends) are arbitrary code
  // execution during target builds.
  'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS',
  // Runtime loader/config injection points.
  'NODE_OPTIONS', 'NODE_PATH', 'BASH_ENV', 'ENV', 'PYTHONSTARTUP', 'PYTHONPATH',
  'PYTHONHOME',
  'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM',
  'NPM_CONFIG_USERCONFIG', 'NPM_CONFIG_GLOBALCONFIG',
  // Registry/index redirection (dependency-substitution / credential exfil
  // channels for package installs during target builds).
  'PIP_INDEX_URL', 'PIP_EXTRA_INDEX_URL',
  'npm_config_registry', 'NPM_CONFIG_REGISTRY',
  // CA-bundle substitution would let a target intercept TLS to the fork RPC.
  'CURL_CA_BUNDLE',
]);

const FORBIDDEN_OVERRIDE_PREFIXES = [
  'LD_', 'DYLD_', // dynamic loader injection
  'SSH_', // agents
  'GIT_', // credential helpers and config overrides
  'AWS_', 'AZURE_', 'GOOGLE_', 'GCLOUD_', // cloud profiles/credentials
];

const FORBIDDEN_OVERRIDE_SUFFIX =
  /(^|_)(API_KEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|TOKEN|SECRET|PASSWORD|CREDENTIALS|MNEMONIC|SEED_PHRASE)$/i;

const FORBIDDEN_OVERRIDE_MISC =
  /^(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|.*_RPC_URL|.*RPC_PROVIDER.*|.*PROVIDER_URL)$/i;

/** True when `name` may be set through the trusted-override channel. */
export function isAllowedTargetEnvOverride(name: string): boolean {
  if (FORBIDDEN_OVERRIDE_EXACT.has(name)) return false;
  if (FORBIDDEN_OVERRIDE_PREFIXES.some((prefix) => name.startsWith(prefix))) return false;
  if (FORBIDDEN_OVERRIDE_SUFFIX.test(name)) return false;
  if (name !== 'RPC_URL' && FORBIDDEN_OVERRIDE_MISC.test(name)) return false;
  return true;
}

/** Throw when an override attempts to set a forbidden variable. */
export function assertAllowedTargetEnvOverride(name: string): void {
  if (!isAllowedTargetEnvOverride(name)) {
    throw new Error(`Refusing target-environment override for ${name}: credential-bearing roots, loader variables, and unrelated RPC/provider variables are rejected (roadmap §3.2)`);
  }
}

/**
 * Build an environment for tools that may execute target-controlled build
 * configuration. Host variables are allowlisted so newly introduced secrets
 * are denied by default. Callers may deliberately add a value (for example a
 * selected local/fork RPC URL) through `overrides`; those values are trusted
 * Argus inputs rather than ambient host state, and forbidden names (home,
 * PATH, config roots, auth, loader, unrelated RPC/provider variables) are
 * rejected via {@link assertAllowedTargetEnvOverride}.
 *
 * `homeDir` (roadmap §3.1) lets the audit-scoped TargetExecutionContext
 * replace the shared per-UID temporary home with its own mkdtemp home.
 */
export function sanitizedTargetEnv(
  overrides: NodeJS.ProcessEnv = {},
  source: NodeJS.ProcessEnv = process.env,
  homeDir?: string,
): NodeJS.ProcessEnv {
  const result = pickEnvironment([...BASE_PROCESS_ENV, ...TARGET_TOOL_ENV], source);
  const isolatedHome = homeDir ?? isolatedTargetHome();
  result.HOME = isolatedHome;
  result.USERPROFILE = isolatedHome;
  result.XDG_CONFIG_HOME = join(isolatedHome, '.config');
  for (const [name, value] of Object.entries(overrides)) {
    if (value === undefined) continue;
    assertAllowedTargetEnvOverride(name);
    result[name] = value;
  }
  return result;
}

/** Environment for the native Codex CLI without ambient provider credentials. */
export function sanitizedCodexEnv(
  source: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  return pickEnvironment(CODEX_PROCESS_ENV, source);
}
