import { EditionBook, type EditionKey } from '../catalog/edition-book.js';
import { onServiceDay, operates } from '../catalog/calendar.js';
import { describeJourney, type SelectedJourney } from '../journey/display.js';
import { inspectEdition } from '../wire/edition.js';
import { Reader, Writer, digest, digestSize, hexDigest, sameDigest } from '../wire/bytes.js';
import { MerkleTree, verifyMerklePath } from '../wire/merkle.js';
import { decodeMarkRecord, encodeMark, encodeMarkBytes } from '../wire/service.js';
import { boundedInt, day, fail, limits, readable, token, type Mark, type Service } from '../wire/types.js';

/**
 * XCUT 窄领用件（可单独验证的二进制领用件）。
 *
 * 与 XCVR 交接件不同，XCUT 不嵌入整册展册，只编码受领展签实际经过的
 * 连续站段；每个停站记录都带有按下标绑定的 Merkle 证明，逐层汇聚到
 * 登记展册的来源锚点。证明兄弟节点只是 32 字节摘要，不含任何站名文本。
 *
 * 层级：
 *   站次叶子  SHA256(域标记 || u16 全局站次 || 规范停站字节)
 *   行程根    上述叶子的有序 Merkle 根 markRoot
 *   行程叶子 SHA256(域标记 || u16 目录序号 || 行程身份/期间 || 帧位置/摘要 || markRoot)
 *   册根      全部行程叶子（按目录顺序）的 Merkle 根 bookRoot
 *   来源锚点  SHA256('XCUT-ANCHOR-V1' || 版次头 || 整册 XTIM 摘要 || bookRoot)
 * 收件人持有发布时登记的来源锚点（或已登记展册文件）即可离线核验。
 */
export const cutMagic = Buffer.from('XCUT');
const cutVersion = 1;
const markDomain = 0x4d;
const serviceDomain = 0x53;
const anchorDomain = Buffer.from('XCUT-ANCHOR-V1', 'ascii');
const maxProofDepth = 16;

export const cutTicketLimit = 32;
export const cutLimit = limits.packetBytes + 4 * 1024 * 1024;

export interface CutSelection {
  readonly service: string;
  readonly origin: number;
  readonly boardAt: number;
  readonly leaveAt: number;
}

export interface CutRequest {
  readonly edition: EditionKey;
  readonly destination: string;
  readonly selections: readonly CutSelection[];
}

export interface CutSource {
  readonly issuer: string;
  readonly number: number;
  readonly starts: number;
  readonly ends: number;
  readonly serviceCount: number;
  readonly packetFingerprint: string;
  readonly bookRoot: string;
  readonly sourceAnchor: string;
}

export interface VerifiedCut {
  readonly destination: string;
  readonly source: CutSource;
  readonly cutFingerprint: string;
  readonly tickets: readonly SelectedJourney[];
}

export type CutRegistration = CutSource;

interface ServiceBindingInput {
  readonly index: number;
  readonly id: string;
  readonly label: string;
  readonly firstDay: number;
  readonly lastDay: number;
  readonly daysOfWeek: number;
  readonly markCount: number;
  readonly offset: number;
  readonly length: number;
  readonly frameDigest: Buffer;
  readonly markRoot: Buffer;
}

interface CommitService extends ServiceBindingInput {
  readonly service: Service;
  readonly markTree: MerkleTree;
  readonly serviceLeaf: Buffer;
  readonly serviceProof: Buffer[];
}

interface CutCommitment {
  readonly issuer: string;
  readonly number: number;
  readonly starts: number;
  readonly ends: number;
  readonly serviceCount: number;
  readonly packetFingerprint: Buffer;
  readonly bookRoot: Buffer;
  readonly sourceAnchor: Buffer;
  readonly services: readonly CommitService[];
}

interface SlicePlan {
  readonly service: CommitService;
  readonly start: number;
  readonly end: number;
}

interface ParsedService extends ServiceBindingInput {
  readonly frameDigest: Buffer;
  readonly proof: Buffer[];
}

interface ParsedSlice {
  readonly serviceRef: number;
  readonly start: number;
  readonly count: number;
  readonly marks: Mark[];
  readonly proofs: Buffer[][];
}

interface ParsedTicket {
  readonly sliceRef: number;
  readonly origin: number;
  readonly boardAt: number;
  readonly leaveAt: number;
}

function writeProof(writer: Writer, path: readonly Buffer[]): void {
  boundedInt(path.length, 0, maxProofDepth, 'Merkle 证明长度');
  writer.u8(path.length);
  for (const sibling of path) {
    if (sibling.length !== digestSize) {
      fail('invalid', 'Merkle 证明兄弟摘要长度不符');
    }
    writer.push(sibling);
  }
}

function readProof(reader: Reader): Buffer[] {
  const length = boundedInt(reader.u8(), 0, maxProofDepth, 'Merkle 证明长度');
  const path: Buffer[] = [];
  for (let i = 0; i < length; i += 1) {
    path.push(reader.take(digestSize));
  }
  return path;
}

function markLeafDigest(globalIndex: number, mark: Mark): Buffer {
  const writer = new Writer(limits.frameBytes + 8);
  writer.u8(markDomain).u16(globalIndex).push(encodeMarkBytes(mark));
  return digest(writer.finish());
}

function serviceBindingBytes(input: ServiceBindingInput): Buffer {
  const writer = new Writer(512);
  writer.u8(serviceDomain).u16(input.index)
    .text(input.id, 24)
    .text(input.label, 18)
    .u16(input.firstDay)
    .u16(input.lastDay)
    .u8(input.daysOfWeek)
    .u8(input.markCount)
    .u32(input.offset)
    .u32(input.length)
    .push(input.frameDigest)
    .push(input.markRoot);
  return writer.finish();
}

function anchorPreimage(
  header: { readonly issuer: string; readonly number: number; readonly starts: number; readonly ends: number; readonly serviceCount: number },
  packetFingerprint: Buffer,
  bookRoot: Buffer,
): Buffer {
  const writer = new Writer(256);
  writer.push(anchorDomain)
    .u32(header.number)
    .text(header.issuer, 24)
    .u16(header.starts)
    .u16(header.ends)
    .u16(header.serviceCount)
    .push(packetFingerprint)
    .push(bookRoot);
  return writer.finish();
}

function computeSourceAnchor(
  header: { readonly issuer: string; readonly number: number; readonly starts: number; readonly ends: number; readonly serviceCount: number },
  packetFingerprint: Buffer,
  bookRoot: Buffer,
): Buffer {
  return digest(anchorPreimage(header, packetFingerprint, bookRoot));
}

/** 从已登记的 XTIM 展册字节构建窄领用件的完整承诺（含全部行程的证明树）。 */
export function buildCutCommitment(bookBytes: Buffer): CutCommitment {
  if (bookBytes.length > limits.packetBytes) {
    fail('limit', '来源展册大于允许大小');
  }
  const inspection = inspectEdition(bookBytes);
  interface Intermediate {
    readonly binding: ServiceBindingInput;
    readonly service: Service;
    readonly markTree: MerkleTree;
    readonly serviceLeaf: Buffer;
  }
  const intermediate: Intermediate[] = [];
  const serviceLeaves: Buffer[] = [];
  for (const frame of inspection.frames) {
    if (frame.status !== 'verified') {
      fail('incomplete', `来源展册第 ${frame.index + 1} 条行程无法核验，不能签发窄领用件`, frame.offset);
    }
    const service = frame.service;
    const markLeaves = service.marks.map((mark, index) => markLeafDigest(index, mark));
    const markTree = new MerkleTree(markLeaves);
    const markRoot = markTree.root;
    const frameDigest = Buffer.from(frame.digest, 'hex');
    const binding: ServiceBindingInput = {
      index: frame.index,
      id: service.id,
      label: service.label,
      firstDay: service.firstDay,
      lastDay: service.lastDay,
      daysOfWeek: service.daysOfWeek,
      markCount: service.marks.length,
      offset: frame.offset,
      length: frame.length,
      frameDigest,
      markRoot,
    };
    const serviceLeaf = digest(serviceBindingBytes(binding));
    serviceLeaves.push(serviceLeaf);
    intermediate.push({ binding, service, markTree, serviceLeaf });
  }
  const bookTree = new MerkleTree(serviceLeaves);
  const bookRoot = bookTree.root;
  const services: CommitService[] = intermediate.map(item => ({
    ...item.binding,
    service: item.service,
    markTree: item.markTree,
    serviceLeaf: item.serviceLeaf,
    serviceProof: bookTree.proof(item.binding.index),
  }));
  const packetFingerprint = digest(bookBytes);
  const header = {
    issuer: inspection.header.issuer,
    number: inspection.header.number,
    starts: inspection.header.starts,
    ends: inspection.header.ends,
    serviceCount: services.length,
  };
  const sourceAnchor = computeSourceAnchor(header, packetFingerprint, bookRoot);
  return { ...header, packetFingerprint, bookRoot, sourceAnchor, services };
}

/** 计算发布登记用的来源标识（锚点 + 既有整册摘要）。 */
export function cutRegistrationForBook(bookBytes: Buffer): CutRegistration {
  const commitment = buildCutCommitment(bookBytes);
  return {
    issuer: commitment.issuer,
    number: commitment.number,
    starts: commitment.starts,
    ends: commitment.ends,
    serviceCount: commitment.serviceCount,
    packetFingerprint: commitment.packetFingerprint.toString('hex'),
    bookRoot: commitment.bookRoot.toString('hex'),
    sourceAnchor: commitment.sourceAnchor.toString('hex'),
  };
}

/** 对切片内连续站次执行与整册一致的合法站次校验（边界按全局站次判定）。 */
function checkSliceSequence(serviceId: string, marks: readonly Mark[], start: number, total: number): void {
  let previous = -1;
  const names = new Map<string, string>();
  marks.forEach((mark, j) => {
    const globalIndex = start + j;
    const first = globalIndex === 0;
    const last = globalIndex === total - 1;
    token(mark.station, '站点简称');
    readable(mark.name, '展台名称');
    const arrival = mark.arrival === null ? null : boundedInt(mark.arrival, 0, limits.maximumOffset, '到离分钟');
    const departure = mark.departure === null ? null : boundedInt(mark.departure, 0, limits.maximumOffset, '到离分钟');
    if (first !== (arrival === null)) {
      fail('invalid', `行程 ${serviceId} 的首站到离字段缺失情况不合规`);
    }
    if (last !== (departure === null)) {
      fail('invalid', `行程 ${serviceId} 的末站出发字段缺失情况不合规`);
    }
    if ((first && (!mark.boards || mark.alights)) || (last && (mark.boards || !mark.alights))) {
      fail('invalid', `行程 ${serviceId} 首末站的上下车标记不合规`);
    }
    const next = arrival ?? departure;
    if (next === null || next <= previous) {
      fail('invalid', `行程 ${serviceId} 第 ${globalIndex + 1} 站的时刻顺序不合法`);
    }
    if (arrival !== null && departure !== null && arrival > departure) {
      fail('invalid', `行程 ${serviceId} 在 ${mark.station} 的到达晚于出发`);
    }
    const dwell = departure !== null && arrival !== null ? departure - arrival : 0;
    if (!first && !last && dwell === 0 && (mark.boards || mark.alights)) {
      fail('invalid', `行程 ${serviceId} 的未停留中间站不能办理上下车`);
    }
    const known = names.get(mark.station);
    if (known !== undefined && known !== mark.name) {
      fail('conflict', `行程 ${serviceId} 内站点 ${mark.station} 对应多个名称`);
    }
    names.set(mark.station, mark.name);
    previous = departure ?? next;
  });
}

function selectionKey(input: CutSelection): string {
  return [input.origin, input.service, input.boardAt, input.leaveAt].join('/');
}

/** 从已发布货架签发 XCUT 窄领用件；请求校验与旧交接件使用同一套回放规则。 */
export function makeCut(book: EditionBook, request: CutRequest): Buffer {
  const destination = readable(request.destination, '领用展台', 96);
  boundedInt(request.selections.length, 1, cutTicketLimit, '领用展签数量');
  const edition: EditionKey = {
    issuer: token(request.edition.issuer, '发布单位'),
    number: boundedInt(request.edition.number, 1, 0xffffffff, '版次'),
  };
  const sourceBytes = book.source(edition);
  const commitment = buildCutCommitment(sourceBytes);
  if (commitment.issuer !== edition.issuer || commitment.number !== edition.number) {
    fail('mismatch', '领用请求的版次与货架中冻结的来源展册不一致');
  }
  const serviceById = new Map(commitment.services.map(entry => [entry.service.id, entry]));

  const planned = request.selections.map((raw, position) => {
    const input: CutSelection = {
      service: token(raw.service, '固定行程编号'),
      origin: day(raw.origin),
      boardAt: boundedInt(raw.boardAt, 0, limits.marks - 1, '上车站序号'),
      leaveAt: boundedInt(raw.leaveAt, 0, limits.marks - 1, '下车站序号'),
    };
    if (input.boardAt >= input.leaveAt) {
      fail('invalid', '下车站应在上车站之后');
    }
    if (!serviceById.has(input.service)) {
      fail('missing', `登记展册 ${edition.issuer}/${edition.number} 中没有行程 ${input.service}`);
    }
    // 完整业务回放：营业日、跨午夜始发日、上下车权限与站次都在此核验。
    const journey = describeJourney(book, { ...input, edition });
    return { input, journey, position };
  });

  const keys = new Set<string>();
  for (const item of planned) {
    const key = selectionKey(item.input);
    if (keys.has(key)) {
      fail('conflict', '窄领用件重复领用同一展签');
    }
    keys.add(key);
  }

  // 按行程收集区间，合并重叠/共站区间为最小连续站段；不相交区间绝不合并，
  // 因此站段之间的无关站点不会进入可解码内容。
  const intervalsByService = new Map<string, { b: number; l: number; position: number }[]>();
  planned.forEach((item) => {
    const list = intervalsByService.get(item.input.service) ?? [];
    list.push({ b: item.input.boardAt, l: item.input.leaveAt, position: item.position });
    intervalsByService.set(item.input.service, list);
  });

  const slices: SlicePlan[] = [];
  const sliceRefByTicket = new Map<number, number>();
  for (const svc of commitment.services) {
    const intervals = intervalsByService.get(svc.service.id);
    if (!intervals) {
      continue;
    }
    intervals.sort((left, right) => left.b - right.b || left.l - right.l);
    let merged: { start: number; end: number; positions: number[] } | null = null;
    const owners: { start: number; end: number; positions: number[] }[] = [];
    for (const interval of intervals) {
      if (merged !== null && interval.b <= merged.end) {
        merged.end = Math.max(merged.end, interval.l);
        merged.positions.push(interval.position);
      } else {
        merged = { start: interval.b, end: interval.l, positions: [interval.position] };
        owners.push(merged);
      }
    }
    for (const owner of owners) {
      const ref = slices.length;
      slices.push({ service: svc, start: owner.start, end: owner.end });
      for (const position of owner.positions) {
        sliceRefByTicket.set(position, ref);
      }
    }
  }
  if (slices.length === 0 || sliceRefByTicket.size !== planned.length) {
    fail('incomplete', '领用清单未能组织出完整的站段证据');
  }

  const usedServices = commitment.services.filter(svc =>
    slices.some(slice => slice.service === svc));
  const serviceRefById = new Map<string, number>(usedServices.map((svc, ref) => [svc.service.id, ref]));

  const body = new Writer(cutLimit);
  body.text(commitment.issuer, 24)
    .u32(commitment.number)
    .u16(commitment.starts)
    .u16(commitment.ends)
    .u16(commitment.serviceCount)
    .push(commitment.packetFingerprint)
    .push(commitment.bookRoot)
    .push(commitment.sourceAnchor)
    .text(destination, 96);

  body.u8(usedServices.length);
  for (const svc of usedServices) {
    const service = svc.service;
    body.text(service.id, 24)
      .text(service.label, 18)
      .u16(service.firstDay)
      .u16(service.lastDay)
      .u8(service.daysOfWeek)
      .u8(service.marks.length)
      .u32(svc.offset)
      .u32(svc.length)
      .push(svc.frameDigest)
      .push(svc.markRoot)
      .u16(svc.index);
    writeProof(body, svc.serviceProof);
  }

  body.u8(slices.length);
  for (const slice of slices) {
    const serviceRef = serviceRefById.get(slice.service.service.id);
    if (serviceRef === undefined) {
      fail('incomplete', '站段缺少所属行程登记');
    }
    const count = slice.end - slice.start + 1;
    body.u8(serviceRef)
      .u8(slice.start)
      .u8(count);
    for (let index = slice.start; index <= slice.end; index += 1) {
      encodeMark(body, slice.service.service.marks[index]);
    }
    for (let index = slice.start; index <= slice.end; index += 1) {
      writeProof(body, slice.service.markTree.proof(index));
    }
  }

  body.u8(planned.length);
  planned.forEach((item, position) => {
    const sliceRef = sliceRefByTicket.get(position);
    if (sliceRef === undefined) {
      fail('incomplete', `展签 ${item.journey.printedLabel} 缺少站段引用`);
    }
    body.u8(sliceRef)
      .u16(item.input.origin)
      .u8(item.input.boardAt)
      .u8(item.input.leaveAt);
  });

  const payload = body.finish();
  return new Writer(cutLimit)
    .push(cutMagic)
    .u8(cutVersion)
    .push(digest(payload))
    .push(payload)
    .finish();
}

/** 直接以展册字节签发（内部走同一套发布校验）。 */
export function makeCutFromBookBytes(bookBytes: Buffer, request: CutRequest): Buffer {
  const book = new EditionBook();
  book.publish(bookBytes);
  return makeCut(book, request);
}

/** 解析并离线核验 XCUT；expectedAnchor 为收件人发布时登记的来源锚点。 */
export function verifyCut(bytes: Buffer, expectedAnchor?: Buffer | string): VerifiedCut {
  if (bytes.length > cutLimit) {
    fail('limit', '窄领用件超过可读范围');
  }
  const wrapper = new Reader(bytes);
  wrapper.magic(cutMagic);
  wrapper.version(cutVersion);
  const expectedBodyDigest = wrapper.take(digestSize);
  const bodyBase = wrapper.position;
  const body = wrapper.take(wrapper.remaining);
  if (!sameDigest(expectedBodyDigest, digest(body))) {
    fail('checksum', '窄领用件整体摘要不符，内容可能被改动', bodyBase - digestSize);
  }

  const reader = new Reader(body, bodyBase);
  const issuer = token(reader.text('发布单位', 24), '发布单位');
  const number = boundedInt(reader.u32(), 1, 0xffffffff, '版次');
  const starts = day(reader.u16());
  const ends = day(reader.u16());
  if (starts > ends) {
    fail('invalid', '展册生效区间倒置');
  }
  const bookServiceCount = boundedInt(reader.u16(), 1, limits.services, '登记行程总数');
  const packetFingerprint = reader.take(digestSize);
  const bookRoot = reader.take(digestSize);
  const carriedAnchor = reader.take(digestSize);
  const destination = readable(reader.text('领用展台', 96), '领用展台');

  const referencedServiceCount = boundedInt(reader.u8(), 1, cutTicketLimit, '引用行程数');
  const services: ParsedService[] = [];
  const serviceIds = new Set<string>();
  const serviceIndexes = new Set<number>();
  for (let i = 0; i < referencedServiceCount; i += 1) {
    const id = token(reader.text('固定行程编号', 24), '固定行程编号');
    const label = token(reader.text('展签车号', 18), '展签车号', 18);
    const firstDay = day(reader.u16());
    const lastDay = day(reader.u16());
    if (firstDay > lastDay) {
      fail('invalid', `行程 ${id} 的有效日倒置`);
    }
    const daysOfWeek = boundedInt(reader.u8(), 1, 127, '营业日位图');
    const markCount = boundedInt(reader.u8(), 2, limits.marks, '站点数');
    const offset = boundedInt(reader.u32(), 0, limits.packetBytes - 1, '行程帧位置');
    const length = boundedInt(reader.u32(), 1, limits.frameBytes, '行程帧长度');
    const frameDigest = reader.take(digestSize);
    const markRoot = reader.take(digestSize);
    const index = boundedInt(reader.u16(), 0, bookServiceCount - 1, '行程目录序号');
    const proof = readProof(reader);
    if (serviceIds.has(id)) {
      fail('conflict', `窄领用件重复引用行程 ${id}`);
    }
    if (serviceIndexes.has(index)) {
      fail('conflict', `窄领用件的行程目录序号 ${index} 重复`);
    }
    serviceIds.add(id);
    serviceIndexes.add(index);
    services.push({
      index, id, label, firstDay, lastDay, daysOfWeek, markCount,
      offset, length, frameDigest, markRoot, proof,
    });
  }

  const sliceCount = boundedInt(reader.u8(), 1, cutTicketLimit, '站段数');
  const slices: ParsedSlice[] = [];
  for (let i = 0; i < sliceCount; i += 1) {
    const serviceRef = boundedInt(reader.u8(), 0, referencedServiceCount - 1, '站段所属行程');
    const start = boundedInt(reader.u8(), 0, limits.marks - 1, '站段起始站次');
    const count = boundedInt(reader.u8(), 2, limits.marks, '站段站数');
    const service = services[serviceRef];
    if (start + count > service.markCount) {
      fail('invalid', `行程 ${service.id} 的站段超出登记站点范围`);
    }
    const marks: Mark[] = [];
    for (let j = 0; j < count; j += 1) {
      marks.push(decodeMarkRecord(reader));
    }
    const proofs: Buffer[][] = [];
    for (let j = 0; j < count; j += 1) {
      proofs.push(readProof(reader));
    }
    checkSliceSequence(service.id, marks, start, service.markCount);
    for (let j = 0; j < count; j += 1) {
      const globalIndex = start + j;
      const leaf = markLeafDigest(globalIndex, marks[j]);
      if (!verifyMerklePath(service.markCount, globalIndex, leaf, proofs[j], service.markRoot)) {
        fail('checksum', `行程 ${service.id} 第 ${globalIndex + 1} 站的证据无法对到登记行程根`);
      }
    }
    slices.push({ serviceRef, start, count, marks, proofs });
  }

  const ticketCount = boundedInt(reader.u8(), 1, cutTicketLimit, '领用展签数量');
  const ticketsInput: ParsedTicket[] = [];
  for (let i = 0; i < ticketCount; i += 1) {
    const sliceRef = boundedInt(reader.u8(), 0, sliceCount - 1, '展签站段引用');
    const origin = day(reader.u16());
    const boardAt = boundedInt(reader.u8(), 0, limits.marks - 1, '上车站序号');
    const leaveAt = boundedInt(reader.u8(), 0, limits.marks - 1, '下车站序号');
    ticketsInput.push({ sliceRef, origin, boardAt, leaveAt });
  }
  reader.end();

  // 行程级证明把每个被引用行程钉到整册目录根。
  for (const service of services) {
    const leaf = digest(serviceBindingBytes(service));
    if (!verifyMerklePath(bookServiceCount, service.index, leaf, service.proof, bookRoot)) {
      fail('checksum', `行程 ${service.id} 的来源证明无法对到登记展册目录根`);
    }
  }

  const header = { issuer, number, starts, ends, serviceCount: bookServiceCount };
  const recomputedAnchor = computeSourceAnchor(header, packetFingerprint, bookRoot);
  if (!sameDigest(recomputedAnchor, carriedAnchor)) {
    fail('checksum', '窄领用件携带的来源标识与承诺重算结果不符');
  }
  const registeredAnchor = normalizeAnchor(expectedAnchor);
  if (registeredAnchor !== undefined) {
    if (!sameDigest(recomputedAnchor, registeredAnchor)) {
      fail('mismatch', '窄领用件来源与发布时登记的来源标识不一致：可能替换了来源展册');
    }
  }

  const tickets: SelectedJourney[] = [];
  const claimKeys = new Set<string>();
  for (const ticket of ticketsInput) {
    const slice = slices[ticket.sliceRef];
    const service = services[slice.serviceRef];
    const claimKey = `${service.id}/${ticket.origin}/${ticket.boardAt}/${ticket.leaveAt}`;
    if (claimKeys.has(claimKey)) {
      fail('conflict', '窄领用件含重复展签');
    }
    claimKeys.add(claimKey);

    if (ticket.boardAt >= ticket.leaveAt) {
      fail('invalid', `展签 ${service.label} 的下车站应在上车站之后`);
    }
    if (ticket.boardAt < slice.start || ticket.leaveAt > slice.start + slice.count - 1) {
      fail('mismatch', `展签 ${service.label} 声称的乘段超出已逐站举证的连续站段，不能按该范围领用`);
    }
    if (ticket.boardAt >= service.markCount || ticket.leaveAt >= service.markCount) {
      fail('invalid', `展签 ${service.label} 的站次超出登记行程`);
    }
    const operatesOnOrigin = ticket.origin >= service.firstDay && ticket.origin <= service.lastDay
      && operates(service.daysOfWeek, ticket.origin);
    if (!operatesOnOrigin) {
      fail('missing', `行程 ${service.id} 在始发日 ${ticket.origin} 不属于登记营业范围`);
    }

    const board = slice.marks[ticket.boardAt - slice.start];
    const alight = slice.marks[ticket.leaveAt - slice.start];
    if (board === undefined || alight === undefined) {
      fail('incomplete', `展签 ${service.label} 的上下车站缺少证据`);
    }
    if (board.departure === null || !board.boards) {
      fail('invalid', `行程 ${service.id} 的上车站 ${board.station} 不能办理上车`);
    }
    if (alight.arrival === null || !alight.alights) {
      fail('invalid', `行程 ${service.id} 的下车站 ${alight.station} 不能办理下车`);
    }

    tickets.push({
      stableService: service.id,
      printedLabel: service.label,
      origin: ticket.origin,
      edition: { issuer, number },
      editionFingerprint: packetFingerprint.toString('hex'),
      source: {
        index: service.index,
        offset: service.offset,
        length: service.length,
        digest: service.frameDigest.toString('hex'),
      },
      boarding: {
        station: board.station,
        name: board.name,
        stopIndex: ticket.boardAt,
        departure: onServiceDay(ticket.origin, board.departure),
      },
      alighting: {
        station: alight.station,
        name: alight.name,
        stopIndex: ticket.leaveAt,
        arrival: onServiceDay(ticket.origin, alight.arrival),
      },
      durationMinutes: alight.arrival - board.departure,
    });
  }

  return {
    destination,
    source: {
      ...header,
      packetFingerprint: packetFingerprint.toString('hex'),
      bookRoot: bookRoot.toString('hex'),
      sourceAnchor: recomputedAnchor.toString('hex'),
    },
    cutFingerprint: hexDigest(bytes),
    tickets,
  };
}

/** 把登记锚点归一化为 32 字节：接受 Buffer 或 64 位十六进制字符串。 */
export function normalizeAnchor(expectedAnchor: Buffer | string | undefined): Buffer | undefined {
  if (expectedAnchor === undefined) {
    return undefined;
  }
  if (Buffer.isBuffer(expectedAnchor)) {
    if (expectedAnchor.length !== digestSize) {
      fail('invalid', '登记来源标识必须是 32 字节摘要');
    }
    return expectedAnchor;
  }
  if (!/^[0-9a-fA-F]{64}$/.test(expectedAnchor)) {
    fail('invalid', '登记来源标识应为 64 位十六进制摘要');
  }
  return Buffer.from(expectedAnchor, 'hex');
}

/** 把命令行传入的登记标识（64 位十六进制）解析为锚点字节。 */
export function parseRegisteredAnchor(value: string): Buffer {
  return normalizeAnchor(value) as Buffer;
}

// 命名别名：兼容不同入口习惯，行为完全一致。
export const makeNarrowCut = makeCut;
export const verifyNarrowCut = verifyCut;
export const makeNarrowReceipt = makeCut;
export const verifyNarrowReceipt = verifyCut;
export const makeCutReceipt = makeCut;
export const verifyCutReceipt = verifyCut;
export const makeSlip = makeCut;
export const verifySlip = verifyCut;
export const makeClaim = makeCut;
export const verifyClaim = verifyCut;
