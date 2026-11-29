// Refreshes the shipped Public Suffix List (D5). Run now and then: node scripts/update-psl.ts
import { writeFileSync } from 'node:fs';

const res = await fetch('https://publicsuffix.org/list/public_suffix_list.dat');
if (!res.ok) throw new Error(`HTTP ${res.status}`);
const text = await res.text();
if (!text.includes('===BEGIN ICANN DOMAINS===') || !text.includes('===BEGIN PRIVATE DOMAINS===')) throw new Error('unexpected content');
writeFileSync(new URL('../src/modules/data/public_suffix_list.dat', import.meta.url), text);
console.log(`ok, ${text.split('\n').length} lines`);
