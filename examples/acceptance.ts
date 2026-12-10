import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { cutover, earlier, issuer, later, oldLast } from './synthetic.js';
import {
  forbiddenStrings,
  mixedCutRequest,
  mixedEdition,
  mixedIssuer,
  mixedEditionNumber,
} from './mixed.js';
import { EditionBook } from '../src/catalog/edition-book.js';
import { compareEditions } from '../src/catalog/transition.js';
import { makeReceipt, verifyReceipt } from '../src/handover/receipt.js';
import { cutRegistrationForBook, makeCut, verifyCut } from '../src/handover/cut.js';
import { findJourneys } from '../src/journey/display.js';
import { encodeEdition, inspectEdition } from '../src/wire/edition.js';
import { extractFrame, survey } from '../src/wire/projection.js';

const shelf = new EditionBook();
const old = encodeEdition(earlier());
const current = encodeEdition(later());
shelf.publish(old);
const damaged = Buffer.from(current);
const first = inspectEdition(damaged).frames[0];
damaged[first.offset + first.length - 1] ^= 3;
assert.equal(survey(damaged).damaged, 1);
assert.equal(extractFrame(damaged, { service: 'PAPER' }).service.label, 'Q017');
assert.throws(() => shelf.publish(damaged), /尚未核验/);
shelf.publish(current);
const view = findJourneys(shelf, {
  issuer, from: 'RIVER', to: 'YARD',
  earliest: { day: cutover, minute: 0 },
  latest: { day: cutover, minute: 75 },
});
assert.equal(view.total, 1);
const [ticket] = view.entries;
assert.equal(ticket.printedLabel, 'Q011');
assert.equal(ticket.edition.number, 17);
assert.equal(ticket.boarding.departure.minute, 15);
const receipt = makeReceipt(shelf, {
  edition: ticket.edition, destination: '清晨展台',
  selections: [{ service: ticket.stableService, origin: ticket.origin, boardAt: 1, leaveAt: 2 }],
});
const readback = verifyReceipt(receipt);
assert.deepEqual(readback.tickets, [ticket]);
const change = compareEditions(shelf, {
  previous: { issuer, number: 17 }, next: { issuer, number: 18 }, beforeDay: oldLast, afterDay: cutover,
});
assert.equal(change.reusedLabels[0].nextService, 'GLASS');

// ---- 小展厅窄领用件：混合两厅合成册上的选择性、可离线核验交付 ----
const mixedBytes = encodeEdition(mixedEdition());
const mixedShelf = new EditionBook();
mixedShelf.publish(mixedBytes);
const mixedRequest = mixedCutRequest('东厅小展厅');
const cut = makeCut(mixedShelf, mixedRequest);
const oldStyleHandover = makeReceipt(mixedShelf, mixedRequest);
const registration = cutRegistrationForBook(mixedBytes);
const cutReadback = verifyCut(cut, Buffer.from(registration.sourceAnchor, 'hex'));
assert.equal(cutReadback.tickets.length, 2);
assert.equal(cutReadback.source.issuer, mixedIssuer);
assert.equal(cutReadback.source.number, mixedEditionNumber);
// 两张展签共用 EAST-DEMO 的 [2,3] 小段，回放结果与全册一致。
assert.equal(cutReadback.tickets[0].boarding.station, 'EPARK');
assert.equal(cutReadback.tickets[1].alighting.station, 'EHALL');
// 只交付受领站段：西厅车次/站名与东厅越界首站都不得出现在可解码字节中。
for (const forbidden of forbiddenStrings()) {
  assert.equal(cut.includes(Buffer.from(forbidden, 'utf8')), false, `窄件泄露 ${forbidden}`);
}
// 混合两厅时窄件必须比附整册的旧交接件更小。
assert.ok(cut.length < oldStyleHandover.length, `${cut.length} < ${oldStyleHandover.length}`);
// 登记锚点不符（替换来源）必须被查出。
assert.throws(
  () => verifyCut(cut, Buffer.alloc(32, 0x5a)),
  /登记的来源标识/,
);
// 篡改共用站名并重算外层摘要后，Merkle 证据核验必须失败。
const tampered = Buffer.from(cut);
const nameAt = tampered.indexOf(Buffer.from('东厅镜河展台', 'utf8'));
assert.notEqual(nameAt, -1);
tampered[nameAt + 3] ^= 0x01;
createHash('sha256').update(tampered.subarray(37)).digest().copy(tampered, 5);
assert.throws(() => verifyCut(tampered, Buffer.from(registration.sourceAnchor, 'hex')), /证据|摘要|UTF-8/);
// 旧全册与旧交接件在混合册上仍正常校验。
assert.equal(verifyReceipt(makeReceipt(mixedShelf, mixedRequest)).tickets.length, 2);

console.log(JSON.stringify({
  damagedFrames: 1, laterEdition: 18, overnightLabel: ticket.printedLabel,
  claimedEdition: readback.edition.number, reassignedLabel: change.reusedLabels[0].label,
  mixedBookBytes: mixedBytes.length,
  oldHandoverBytes: oldStyleHandover.length,
  cutBytes: cut.length,
  cutSmallerThanOldHandover: cut.length < oldStyleHandover.length,
  cutLeakFree: true,
  cutTamperRejected: true,
  cutSourceAnchor: registration.sourceAnchor.slice(0, 16),
}));
