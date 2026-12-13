import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { readFile, writeFile } from 'node:fs/promises'
import { basename, join } from 'node:path'

const [mode, ...files] = process.argv.slice(2)
const keyFile = () => join(process.env.PULCHRA_SERVER_SIGNING_DIRECTORY, 'update-ml-dsa-65.pk8')
const passphrase = process.env.PULCHRA_SERVER_UPDATE_PASSPHRASE

async function main() {
  if (!['sign', 'verify'].includes(mode) || !files.length) throw Error('Expected sign or verify and versioned packages')
  const raw = await readFile(new URL('../packaging/update-ml-dsa-65.pub', import.meta.url))
  // DER SubjectPublicKeyInfo prefix for the 1952-byte FIPS 204 ML-DSA-65 public key.
  const prefix = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex')
  const trusted = createPublicKey({key: Buffer.concat([prefix, raw]), format: 'der', type: 'spki'})
  const secret = mode === 'sign' ? createPrivateKey({ key: await readFile(keyFile()), passphrase }) : undefined
  if (secret && !createPublicKey(secret).equals(trusted)) throw Error('Incorrect server release signing key')
  for (const file of files) {
    const name = basename(file)
    if (!/^pulchra-server-\d+\.\d+\.\d+-(windows-x86_64-setup\.exe|(linux-x86_64|macos-arm64)\.tar\.gz)$/.test(name))
      throw Error('Invalid server package name')
    const hash = createHash('sha256')
    for await (const chunk of createReadStream(file)) hash.update(chunk)
    const message = Buffer.from(['pulchra-server-update-v1', name, hash.digest('hex'), ''].join('\n'), 'ascii')
    // ML-DSA signing is randomized. Keep a valid sidecar byte-for-byte on retries.
    let existing
    try { existing = await readFile(file + '.sig') }
    catch (error) { if (error.code !== 'ENOENT' || !secret) throw error }
    if (existing?.length === 3309 && verify(null, message, trusted, existing)) continue
    if (!secret) throw Error('Invalid server update signature for ' + name)
    const signature = sign(null, message, secret)
    if (!verify(null, message, trusted, signature)) throw Error('Invalid server update signature for ' + name)
    await writeFile(file + '.sig', signature)
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1 })
