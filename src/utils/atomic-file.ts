import { randomUUID } from 'crypto';
import { mkdir, open, rename, unlink } from 'fs/promises';
import { dirname, join } from 'path';

export interface AtomicWriteOptions {
  /** Mode applied to the temporary inode before publication. */
  mode?: number;
  /** Sync file contents and the parent directory before returning. */
  durable?: boolean;
}

async function syncDirectory(directory: string): Promise<void> {
  try {
    const handle = await open(directory, 'r');
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch (error) {
    // Directory fsync is unavailable on a few supported platforms/filesystems.
    const code = (error as NodeJS.ErrnoException).code;
    if (!['EINVAL', 'EISDIR', 'ENOTSUP', 'EPERM', 'EACCES'].includes(code ?? '')) throw error;
  }
}

/** Publish a complete file with a same-directory atomic rename. */
export async function writeFileAtomically(
  path: string,
  data: string | Uint8Array,
  encoding: BufferEncoding = 'utf-8',
  options: AtomicWriteOptions = {},
): Promise<void> {
  const directory = dirname(path);
  await mkdir(directory, { recursive: true });
  const tempPath = join(directory, `.${randomUUID()}.${process.pid}.tmp`);
  let handle: Awaited<ReturnType<typeof open>> | null = null;
  try {
    handle = await open(tempPath, 'wx', options.mode ?? 0o666);
    if (typeof data === 'string') await handle.writeFile(data, { encoding });
    else await handle.writeFile(data);
    if (options.mode !== undefined) await handle.chmod(options.mode);
    if (options.durable) await handle.sync();
    await handle.close();
    handle = null;
    await rename(tempPath, path);
    if (options.durable) await syncDirectory(directory);
  } catch (error) {
    await handle?.close().catch(() => {});
    await unlink(tempPath).catch(() => {});
    throw error;
  }
}
