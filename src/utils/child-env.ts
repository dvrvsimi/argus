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
  // Solidity/Foundry.
  'SOLC', 'SOLC_PATH', 'SOLC_VERSION', 'FOUNDRY_DIR', 'FOUNDRY_PROFILE',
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

function isolatedTargetHome(): string {
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'user';
  const path = join(tmpdir(), `argus-target-home-${uid}`);
  mkdirSync(path, { recursive: true, mode: 0o700 });
  return path;
}

/**
 * Build an environment for tools that may execute target-controlled build
 * configuration. Host variables are allowlisted so newly introduced secrets
 * are denied by default. Callers may deliberately add a value (for example a
 * selected local/fork RPC URL) through `overrides`; those values are trusted
 * Argus inputs rather than ambient host state.
 */
export function sanitizedTargetEnv(
  overrides: NodeJS.ProcessEnv = {},
  source: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const result = pickEnvironment([...BASE_PROCESS_ENV, ...TARGET_TOOL_ENV], source);
  const isolatedHome = isolatedTargetHome();
  result.HOME = isolatedHome;
  result.USERPROFILE = isolatedHome;
  result.XDG_CONFIG_HOME = join(isolatedHome, '.config');
  for (const [name, value] of Object.entries(overrides)) {
    if (value !== undefined) result[name] = value;
  }
  return result;
}

/** Environment for the native Codex CLI without ambient provider credentials. */
export function sanitizedCodexEnv(
  source: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  return pickEnvironment(CODEX_PROCESS_ENV, source);
}
