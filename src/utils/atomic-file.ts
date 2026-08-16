import { randomUUID } from 'crypto';
import { mkdir, rename, unlink, writeFile } from 'fs/promises';
import { dirname, join } from 'path';

/** Publish a complete file with a same-directory atomic rename. */
export async function writeFileAtomically(
  path: string,
  data: string | Uint8Array,
  encoding: BufferEncoding = 'utf-8',
): Promise<void> {
  const directory = dirname(path);
  await mkdir(directory, { recursive: true });
  const tempPath = join(directory, `.${randomUUID()}.${process.pid}.tmp`);
  try {
    if (typeof data === 'string') await writeFile(tempPath, data, encoding);
    else await writeFile(tempPath, data);
    await rename(tempPath, path);
  } catch (error) {
    await unlink(tempPath).catch(() => {});
    throw error;
  }
}
