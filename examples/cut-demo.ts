import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  forbiddenStrings,
  mixedCutRequest,
  mixedEdition,
  mixedIssuer,
  mixedEditionNumber,
  smallHall,
} from './mixed.js';
import { EditionBook } from '../src/catalog/edition-book.js';
import { makeReceipt } from '../src/handover/receipt.js';
import { cutRegistrationForBook, makeCut, verifyCut } from '../src/handover/cut.js';
import { encodeEdition } from '../src/wire/edition.js';

/**
 * 端到端演示：小展厅只领一段示范路线的两张展签。
 * 运行：npm run cut-demo
 */
const bookBytes = encodeEdition(mixedEdition());
const shelf = new EditionBook();
shelf.publish(bookBytes);
const request = mixedCutRequest();

const oldHandover = makeReceipt(shelf, request);
const cut = makeCut(shelf, request);
const registration = cutRegistrationForBook(bookBytes);
const verified = verifyCut(cut, Buffer.from(registration.sourceAnchor, 'hex'));

const leaks = forbiddenStrings().filter(text => cut.includes(Buffer.from(text, 'utf8')));
assert.deepEqual(leaks, []);
assert.ok(cut.length < oldHandover.length);

// 篡改一个共用站名并重封外层摘要，接收方仍须查出证据失效。
const tampered = Buffer.from(cut);
const at = tampered.indexOf(Buffer.from('东厅镜河展台', 'utf8'));
tampered[at + 3] ^= 0x01;
createHash('sha256').update(tampered.subarray(37)).digest().copy(tampered, 5);
let tamperRejected = false;
let tamperCode = '';
try {
  verifyCut(tampered, Buffer.from(registration.sourceAnchor, 'hex'));
} catch (error) {
  tamperRejected = true;
  tamperCode = (error as { kind?: string }).kind ?? 'error';
}
assert.ok(tamperRejected);

const report = {
  scenario: `${mixedIssuer} 版次 ${mixedEditionNumber}：混合两厅合成册 → ${smallHall} 两张共用小段的展签`,
  bytes: {
    registeredBookXTIM: bookBytes.length,
    oldFullBookHandoverXCVR: oldHandover.length,
    narrowCutXCUT: cut.length,
    savingPercent: Math.round((1 - cut.length / oldHandover.length) * 100),
  },
  registeredSourceIdentifier: {
    packetFingerprint: registration.packetFingerprint,
    bookRoot: registration.bookRoot,
    sourceAnchor: registration.sourceAnchor,
  },
  labels: verified.tickets.map(ticket => ({
    printedLabel: ticket.printedLabel,
    service: ticket.stableService,
    originDay: ticket.origin,
    board: `${ticket.boarding.stopIndex} ${ticket.boarding.station} ${ticket.boarding.name} @${ticket.boarding.departure.day}d ${ticket.boarding.departure.minute}m`,
    alight: `${ticket.alighting.stopIndex} ${ticket.alighting.station} ${ticket.alighting.name} @${ticket.alighting.arrival.day}d ${ticket.alighting.arrival.minute}m`,
    durationMinutes: ticket.durationMinutes,
  })),
  privacy: { forbiddenTextOccurrencesInCut: leaks.length, decodedTicketCount: verified.tickets.length },
  tamperDetection: { markTamperResealedRejected: tamperRejected, faultKind: tamperCode },
  offlineVerification: 'verify-cut cut.xcut <sourceAnchor 或 registered.xtim>',
};
console.log(JSON.stringify(report, null, 2));
