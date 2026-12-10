/**
 * 窄领用件的别名入口：实现与格式均在 ./cut.js（XCUT）。
 * 保留 slip/narrow 命名以便不同交接约定引用同一套可验证二进制件。
 */
export {
  cutMagic,
  cutLimit,
  cutTicketLimit,
  makeCut,
  verifyCut,
  makeCutFromBookBytes,
  buildCutCommitment,
  cutRegistrationForBook,
  parseRegisteredAnchor,
  normalizeAnchor,
  makeNarrowCut,
  verifyNarrowCut,
  makeNarrowReceipt,
  verifyNarrowReceipt,
  makeCutReceipt,
  verifyCutReceipt,
  makeSlip,
  verifySlip,
  makeClaim,
  verifyClaim,
} from './cut.js';
export type {
  CutRequest,
  CutSelection,
  CutSource,
  CutRegistration,
  VerifiedCut,
} from './cut.js';
