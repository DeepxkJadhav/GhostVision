import { copyFile, mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const source = resolve(root, 'native/target/release/win-doctor-helper.exe');
const destination = resolve(root, 'resources/win-doctor-helper.exe');

await mkdir(dirname(destination), { recursive: true });
await copyFile(source, destination);
console.log(`Copied native helper to ${destination}`);
