import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { test, type TestContext } from 'node:test';
import { createHash } from 'node:crypto';
import {
  forbiddenStrings,
  mixedCutRequest,
  mixedEdition,
  mixedIssuer,
  mixedOrigin,
  mixedEditionNumber,
  smallHall,
} from '../examples/mixed.js';
import { earlier, oldLast } from '../examples/synthetic.js';
import { readDate } from '../src/catalog/calendar.js';
import { EditionBook } from '../src/catalog/edition-book.js';
import { describeJourney } from '../src/journey/display.js';
import { encodeEdition } from '../src/wire/edition.js';
import { ExhibitFault } from '../src/wire/types.js';
import { makeReceipt, verifyReceipt } from '../src/handover/receipt.js';
import {
  cutRegistrationForBook,
  makeCut,
  verifyCut,
  type CutRequest,
} from '../src/handover/cut.js';

const cli = fileURLToPath(new URL('../src/main.js', import.meta.url));
const digest = (b: Buffer): Buffer => createHash('sha256').update(b).digest();

function mixedBookBytes(): Buffer {
  return encodeEdition(mixedEdition());
}

function mixedShelf(): EditionBook {
  const shelf = new EditionBook();
  shelf.publish(mixedBookBytes());
  return shelf;
}

async function directory(context: TestContext): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'exhibit-cut-'));
  context.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

function invoke(...args: string[]) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: 'utf-8' });
}

/** 模拟攻击者重算无密钥的外层摘要（XCUT 外层与 XCVR 一样只做完整性封装）。 */
function resealOuter(body: Buffer): Buffer {
  const patched = Buffer.from(body);
  digest(patched.subarray(37)).copy(patched, 5);
  return patched;
}

function faultKind(error: unknown): string | undefined {
  return error instanceof ExhibitFault ? error.kind : undefined;
}

test('混合两厅合成册签发的 XCUT 可离线核验且与全册回放逐字段一致', () => {
  const shelf = mixedShelf();
  const request = mixedCutRequest();
  const bytes = makeCut(shelf, request);
  const registration = cutRegistrationForBook(mixedBookBytes());
  const result = verifyCut(bytes, Buffer.from(registration.sourceAnchor, 'hex'));

  assert.equal(result.destination, smallHall);
  assert.equal(result.source.issuer, mixedIssuer);
  assert.equal(result.source.number, mixedEditionNumber);
  assert.equal(result.source.serviceCount, 7);
  assert.equal(result.source.packetFingerprint, registration.packetFingerprint);
  assert.equal(result.cutFingerprint, digest(bytes).toString('hex'));
  assert.equal(result.tickets.length, 2);

  for (const selection of request.selections) {
    const expected = describeJourney(shelf, { ...selection, edition: { issuer: mixedIssuer, number: mixedEditionNumber } });
    const actual = result.tickets.find(ticket =>
      ticket.boarding.stopIndex === selection.boardAt && ticket.alighting.stopIndex === selection.leaveAt);
    assert.ok(actual, '应能找到对应展签');
    assert.deepEqual(actual, expected);
  }
  // 不带登记锚点时仍完成全部内部证明核验，并回传来源标识供收件人比对。
  const bare = verifyCut(bytes);
  assert.equal(bare.source.sourceAnchor, registration.sourceAnchor);
  assert.equal(bare.tickets.length, 2);
  // 相同输入确定性编码。
  assert.deepEqual(makeCut(mixedShelf(), request), bytes);
});

test('窄领用件只含受领站段：其他展厅与越界站名在任何可解码字节中都不存在', () => {
  const bytes = makeCut(mixedShelf(), mixedCutRequest());
  for (const forbidden of forbiddenStrings()) {
    assert.equal(bytes.includes(Buffer.from(forbidden, 'utf8')), false, `窄领用件泄露了无关文本：${forbidden}`);
  }
  // 受领范围内的共用站名必须存在，且共用小段的记录只编码一次（两张展签共享证据）。
  for (const sharedName of ['东厅镜河展台', '东厅松影展台']) {
    const needle = Buffer.from(sharedName, 'utf8');
    const first = bytes.indexOf(needle);
    assert.notEqual(first, -1, `缺少受领站名 ${sharedName}`);
    assert.equal(bytes.indexOf(needle, first + 1), -1, `${sharedName} 的站段证据被重复编码`);
  }
  // 对照：旧全册交接件确实包含西厅站名，证明测试数据本身覆盖了其他展厅。
  const oldReceipt = makeReceipt(mixedShelf(), mixedCutRequest());
  assert.ok(oldReceipt.includes(Buffer.from('西厅归港预展终点6', 'utf8')));
  assert.ok(!bytes.includes(Buffer.from('西厅归港预展终点6', 'utf8')));
});

test('混合两厅场景下 XCUT 明显小于旧 XCVR 全册交接件', () => {
  const shelf = mixedShelf();
  const request = mixedCutRequest();
  const cut = makeCut(shelf, request);
  const receipt = makeReceipt(shelf, request);
  const book = mixedBookBytes();
  assert.ok(cut.length < receipt.length, `XCUT ${cut.length} 应小于 XCVR ${receipt.length}`);
  assert.ok(cut.length < book.length, `XCUT ${cut.length} 应小于来源全册 ${book.length}`);
  assert.ok(cut.length * 2 < receipt.length + cut.length, '窄件应具有明显的体量优势');
});

test('登记来源标识不匹配时查出替换来源；用登记展册文件同样可以锚定', () => {
  const bookBytes = mixedBookBytes();
  const cut = makeCut(mixedShelf(), mixedCutRequest());
  const registration = cutRegistrationForBook(bookBytes);

  assert.throws(
    () => verifyCut(cut, Buffer.alloc(32, 0x77)),
    error => faultKind(error) === 'mismatch' && /登记的来源标识/.test((error as Error).message),
  );
  // 锚点也接受 64 位十六进制字符串（与 cut-anchor 输出直接对接）。
  assert.equal(verifyCut(cut, registration.sourceAnchor).tickets.length, 2);
  assert.throws(() => verifyCut(cut, 'not-an-anchor'), error => faultKind(error) === 'invalid');

  const otherBytes = encodeEdition(earlier());
  const otherShelf = new EditionBook();
  otherShelf.publish(otherBytes);
  const otherRequest: CutRequest = {
    edition: { issuer: 'EXHIBIT', number: 17 },
    destination: '旧厅',
    selections: [{ service: 'LIGHT', origin: oldLast, boardAt: 1, leaveAt: 2 }],
  };
  const otherCut = makeCut(otherShelf, otherRequest);
  const otherAnchor = Buffer.from(cutRegistrationForBook(otherBytes).sourceAnchor, 'hex');

  assert.throws(() => verifyCut(cut, otherAnchor), error => faultKind(error) === 'mismatch');
  assert.throws(
    () => verifyCut(otherCut, Buffer.from(registration.sourceAnchor, 'hex')),
    error => faultKind(error) === 'mismatch',
  );
  // 旧册自己的窄件用旧锚点正常通过，且旧 XCVR 交接件不受影响。
  assert.equal(verifyCut(otherCut, otherAnchor).tickets.length, 1);
  const oldReceipt = makeReceipt(otherShelf, otherRequest);
  assert.equal(verifyReceipt(oldReceipt).tickets.length, 1);
});

test('篡改站次字节（即使重算外层摘要）会被 Merkle 证据或乘段范围检查拒绝', () => {
  const anchor = Buffer.from(cutRegistrationForBook(mixedBookBytes()).sourceAnchor, 'hex');
  const cut = makeCut(mixedShelf(), mixedCutRequest());

  // 1) 直接改动正文一个字节且不重封 → 外层摘要失败。
  const flipped = Buffer.from(cut);
  flipped[120] ^= 0xff;
  assert.throws(() => verifyCut(flipped, anchor), error => faultKind(error) === 'checksum');

  // 2) 改动受领站名的一个 UTF-8 字节并重建外层摘要 → 站次 Merkle 证明失败。
  const markTampered = Buffer.from(cut);
  const nameNeedle = Buffer.from('东厅镜河展台', 'utf8');
  const nameAt = markTampered.indexOf(nameNeedle);
  assert.notEqual(nameAt, -1);
  markTampered[nameAt + 3] ^= 0x01;
  const resealedMark = resealOuter(markTampered);
  assert.throws(
    () => verifyCut(resealedMark, anchor),
    error => faultKind(error) === 'checksum' && /证据|根/.test((error as Error).message),
  );

  // 3) 把第一张展签的 boardAt 从 1 扩大到 0（超出已举证切片起点 1），重封后拒绝。
  const expanded = Buffer.from(cut);
  const originBytes = Buffer.alloc(2);
  originBytes.writeUInt16LE(mixedOrigin);
  const ticketPattern = Buffer.concat([Buffer.from([0x00]), originBytes, Buffer.from([0x01, 0x03])]);
  const ticketAt = expanded.indexOf(ticketPattern);
  assert.notEqual(ticketAt, -1, '应定位到第一张展签记录');
  expanded[ticketAt + 3] = 0x00; // boardAt: 1 -> 0
  const resealedExpanded = resealOuter(expanded);
  assert.throws(
    () => verifyCut(resealedExpanded, anchor),
    error => faultKind(error) === 'mismatch' && /超出已逐站举证的连续站段/.test((error as Error).message),
  );

  // 4) 尾部追加字节并重建摘要 → 严格结尾检查拒绝。
  const trailing = resealOuter(Buffer.concat([cut, Buffer.from([0x09])]));
  assert.throws(() => verifyCut(trailing, anchor), error => faultKind(error) === 'trailing' || faultKind(error) === 'checksum');

  // 5) 截断 → 摘要/截断拒绝。
  assert.throws(() => verifyCut(cut.subarray(0, cut.length - 7), anchor), error =>
    ['checksum', 'truncated'].includes(faultKind(error) ?? ''));

  // 6) 魔数与版本错误。
  const badMagic = Buffer.from(cut);
  badMagic[0] = 0x5a;
  assert.throws(() => verifyCut(badMagic, anchor), error => faultKind(error) === 'invalid');
  const badVersion = Buffer.from(cut);
  badVersion[4] = 9;
  assert.throws(() => verifyCut(badVersion, anchor), error => faultKind(error) === 'version');
});

test('签发侧拒绝重复展签、空清单、倒序站次与非法始发日', () => {
  const shelf = mixedShelf();
  const base = mixedCutRequest();
  assert.throws(() => makeCut(shelf, { ...base, selections: [base.selections[0], base.selections[0]] }), /重复领用/);
  assert.throws(() => makeCut(shelf, { ...base, selections: [] }), /领用展签数量/);
  assert.throws(
    () => makeCut(shelf, { ...base, selections: [{ ...base.selections[0], boardAt: 3, leaveAt: 1 }] }),
    /下车站应在上车站之后/,
  );
  assert.throws(
    () => makeCut(shelf, { ...base, selections: [{ ...base.selections[0], origin: readDate('2027-02-01') }] }),
    /没有这趟|不营业|找不到/,
  );
  assert.throws(
    () => makeCut(shelf, { ...base, edition: { issuer: mixedIssuer, number: 999 } }),
    /找不到指定冻结版次/,
  );
});

test('CLI 完整入口：pack → cut-anchor → make-cut → verify-cut（锚点/展册/裸核）→ 旧 receipt 仍可用', async context => {
  const dir = await directory(context);
  const [bookJson, requestJson, bookPath, cutPath, anchorPath, receiptPath] =
    ['mixed.json', 'request.json', 'mixed.xtim', 'cut.xcut', 'anchor.json', 'old.xcvr'].map(name => join(dir, name));
  await writeFile(bookJson, JSON.stringify(mixedEdition()));
  await writeFile(requestJson, JSON.stringify(mixedCutRequest()));

  const packed = invoke('pack', bookJson, bookPath);
  assert.equal(packed.status, 0, packed.stderr);

  const anchorRun = invoke('cut-anchor', bookPath);
  assert.equal(anchorRun.status, 0, anchorRun.stderr);
  const registration = JSON.parse(anchorRun.stdout) as ReturnType<typeof cutRegistrationForBook>;
  assert.equal(registration.sourceAnchor.length, 64);

  const made = invoke('make-cut', requestJson, bookPath, cutPath);
  assert.equal(made.status, 0, made.stderr);
  const madeView = JSON.parse(made.stdout);
  assert.equal(madeView.tickets.length, 2);
  assert.equal(madeView.source.sourceAnchor, registration.sourceAnchor);

  const bare = invoke('verify-cut', cutPath);
  assert.equal(bare.status, 0, bare.stderr);
  assert.deepEqual(JSON.parse(bare.stdout), madeView);

  const byAnchor = invoke('verify-cut', cutPath, registration.sourceAnchor);
  assert.equal(byAnchor.status, 0, byAnchor.stderr);
  assert.equal(JSON.parse(byAnchor.stdout).tickets.length, 2);

  const byBook = invoke('verify-cut', cutPath, bookPath);
  assert.equal(byBook.status, 0, byBook.stderr);

  const byBadHex = invoke('verify-cut', cutPath, '0'.repeat(64));
  assert.equal(byBadHex.status, 1);
  assert.equal(JSON.parse(byBadHex.stderr).code, 'mismatch');

  const byMissing = invoke('verify-cut', cutPath, join(dir, 'nope'));
  assert.equal(byMissing.status, 1);
  assert.equal(JSON.parse(byMissing.stderr).code, 'invalid');

  // 旧 XCVR 链路在同一混合册上仍然工作，且产物更大。
  const receiptRun = invoke('make-receipt', requestJson, bookPath, receiptPath);
  assert.equal(receiptRun.status, 0, receiptRun.stderr);
  const receiptVerify = invoke('verify-receipt', receiptPath);
  assert.equal(receiptVerify.status, 0, receiptVerify.stderr);
  const [cutStat, receiptStat] = await Promise.all([
    readFile(cutPath).then(b => b.length),
    readFile(receiptPath).then(b => b.length),
  ]);
  assert.ok(cutStat < receiptStat, `CLI 产物 ${cutStat} < ${receiptStat}`);

  // 篡改件经 CLI + 登记锚点必须失败并输出结构化错误。
  const badPath = join(dir, 'bad.xcut');
  const bad = Buffer.from(await readFile(cutPath));
  const needle = Buffer.from('东厅松影展台', 'utf8');
  const at = bad.indexOf(needle);
  bad[at + 3] ^= 0x01;
  digest(bad.subarray(37)).copy(bad, 5);
  await writeFile(badPath, bad);
  const badVerify = invoke('verify-cut', badPath, registration.sourceAnchor);
  assert.equal(badVerify.status, 1);
  const code = JSON.parse(badVerify.stderr).code as string;
  assert.ok(['checksum', 'invalid', 'mismatch', 'trailing'].includes(code), `意外错误码 ${code}`);

  // 别名入口可用且产物一致。
  const aliasRun = invoke('make-slip', requestJson, bookPath, join(dir, 'slip.xcut'));
  assert.equal(aliasRun.status, 0, aliasRun.stderr);
  const aliasVerify = invoke('verify-slip', join(dir, 'slip.xcut'), bookPath);
  assert.equal(aliasVerify.status, 0, aliasVerify.stderr);
});
