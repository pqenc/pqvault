import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';
import { derivePairId, type Role } from '../src/crypto.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

interface PairOptions {
  nameA: string;
  nameB: string;
  outDir: string;
}

function parseArgs(argv: string[]): PairOptions {
  let nameA = 'Alice';
  let nameB = 'Bob';
  let outDir = path.join(rootDir, 'dist');

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--a' && argv[i + 1]) {
      nameA = argv[++i].trim();
    } else if (arg === '--b' && argv[i + 1]) {
      nameB = argv[++i].trim();
    } else if (arg === '--out' && argv[i + 1]) {
      outDir = path.resolve(argv[++i]);
    }
  }

  if (!nameA || !nameB) {
    throw new Error('Both --a and --b names must be non-empty');
  }

  return { nameA, nameB, outDir };
}

function slugify(name: string, fallback: string): string {
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return slug || fallback;
}

function safeInlineJson(value: unknown): string {
  return JSON.stringify(value).replace(/</g, '\\u003c');
}

async function generatePair(): Promise<void> {
  const { nameA, nameB, outDir } = parseArgs(process.argv.slice(2));

  const bundleResult = await esbuild.build({
    entryPoints: [path.join(rootDir, 'src/ui/app.ts')],
    bundle: true,
    minify: true,
    format: 'iife',
    target: ['es2022'],
    platform: 'browser',
    write: false,
    legalComments: 'none',
  });

  const bundledJs = bundleResult.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
  const css = await readFile(path.join(rootDir, 'src/ui/styles.css'), 'utf8');
  const template = await readFile(path.join(rootDir, 'src/ui/template.html'), 'utf8');

  const cssMinified = css
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\s+/g, ' ')
    .replace(/\s*([{}:;,])\s*/g, '$1')
    .trim();

  const baseHtml = template
    .replace('/*__INLINE_CSS__*/', () => cssMinified)
    .replace('/*__INLINE_JS__*/', () => bundledJs);

  const psk = new Uint8Array(randomBytes(32));
  const pskHex = Buffer.from(psk).toString('hex');
  const pairId = derivePairId(psk);

  await mkdir(outDir, { recursive: true });

  const slugA = slugify(nameA, 'party-a');
  const slugB = slugify(nameB, 'party-b');
  const fileA = slugA === slugB ? `${slugA}-a.html` : `${slugA}.html`;
  const fileB = slugA === slugB ? `${slugB}-b.html` : `${slugB}.html`;

  const targets: Array<{ role: Role; selfName: string; peerName: string; fileName: string }> = [
    { role: 'A', selfName: nameA, peerName: nameB, fileName: fileA },
    { role: 'B', selfName: nameB, peerName: nameA, fileName: fileB },
  ];

  console.log(`Generated paired PQVault bundle (Pair ID: ${pairId})`);
  for (const target of targets) {
    const configJson = safeInlineJson({
      role: target.role,
      selfName: target.selfName,
      peerName: target.peerName,
      pskHex,
      pairId,
    });
    const html = baseHtml.replace('/*__PQVAULT_CONFIG__*/null', () => configJson);
    const buf = Buffer.from(html, 'utf8');
    const outPath = path.join(outDir, target.fileName);
    await writeFile(outPath, buf);

    const sha256Hex = createHash('sha256').update(buf).digest('hex');
    const sizeKb = (buf.byteLength / 1024).toFixed(1);
    console.log(`  [${target.role}] ${path.relative(rootDir, outPath)} (${sizeKb} KB)  SHA-256: ${sha256Hex.slice(0, 16).toUpperCase()}`);
  }
  console.log('Deliver the peer HTML offline (USB / AirDrop). Never upload or cloud-sync these files.');
}

await generatePair();
