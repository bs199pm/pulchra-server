/** Ephemeral keys for isolated installer and updater acceptance tests. */
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {basename, join} from 'node:path';
import {readFileSync, writeFileSync} from 'node:fs';

const [mode, directory, file] = process.argv.slice(2);
const secret = join(directory, 'fixture-ml-dsa.pk8');
if (mode === 'init') {
  const {privateKey, publicKey} = generateKeyPairSync('ml-dsa-65');
  writeFileSync(secret, privateKey.export({format:'pem',type:'pkcs8'}), {flag:'wx',mode:0o600});
  writeFileSync(join(directory,'update-ml-dsa-65.pub'), publicKey.export({format:'der',type:'spki'}).subarray(-1952));
} else if (mode === 'sign') {
  const digest = createHash('sha256').update(readFileSync(file)).digest('hex');
  const message = ['pulchra-server-update-v1', basename(file), digest, ''].join('\n');
  process.stdout.write(sign(null,Buffer.from(message),readFileSync(secret)).toString('base64'));
} else throw Error('Expected init or sign');
