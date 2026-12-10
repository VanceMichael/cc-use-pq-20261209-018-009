import { readDate } from '../src/catalog/calendar.js';
import type { CutRequest } from '../src/handover/cut.js';
import type { Edition, Mark } from '../src/wire/types.js';

/**
 * 混合两厅的合成展册：同一发布单位的同一版次里同时登记东厅（小展厅
 * 负责的示范路线）与西厅（其他展厅的预展车次与站名）。
 *
 * 东厅 EAST-DEMO 上有两张展签共用同一条行程的一小段：
 *   展签一 EPARK(1) -> EYARD(3)
 *   展签二 ERIVER(2) -> EHALL(4)
 * 两者重叠站次 2..3（ERIVER、EYARD 及之间的区间），合并为一个连续
 * 站段 [1,4]；EGATE(0) 不在受领范围内，不得出现在窄领用件中。
 */
export const mixedIssuer = 'DUAL-HALL';
export const mixedEditionNumber = 21;
export const mixedStart = readDate('2026-12-14');
export const mixedEnd = readDate('2027-01-10');
export const mixedOrigin = readDate('2026-12-20');
export const smallHall = '东厅小展厅';

function mark(
  station: string,
  name: string,
  arrival: number | null,
  departure: number | null,
): Mark {
  return { station, name, arrival, departure, boards: departure !== null, alights: arrival !== null };
}

export function eastRoute(): Edition['services'][number] {
  return {
    id: 'EAST-DEMO',
    label: 'E-001',
    firstDay: mixedStart,
    lastDay: mixedEnd,
    daysOfWeek: 127,
    marks: [
      mark('EGATE', '东厅迎宾台', null, 540),
      mark('EPARK', '东厅林荫台', 570, 575),
      mark('ERIVER', '东厅镜河展台', 610, 615),
      mark('EYARD', '东厅松影展台', 660, 665),
      mark('EHALL', '东厅终点台', 720, null),
    ],
  };
}

function westPreview(index: number): Edition['services'][number] {
  const code = `WESTPV${String(index + 1).padStart(2, '0')}`;
  const n = index + 1;
  return {
    id: code,
    label: `W-${200 + n}`,
    firstDay: mixedStart,
    lastDay: mixedEnd,
    daysOfWeek: 127,
    marks: [
      mark(`WG${n}`, `西厅预展${n}号迎宾站`, null, 600 + n * 10),
      mark(`WH${n}`, `西厅云锦预展展台${n}`, 640 + n * 10, 645 + n * 10),
      mark(`WP${n}`, `西厅荷风预展展台${n}`, 690 + n * 10, 695 + n * 10),
      mark(`WT${n}`, `西厅钟楼预展展台${n}`, 740 + n * 10, 745 + n * 10),
      mark(`WR${n}`, `西厅归港预展终点${n}`, 800 + n * 10, null),
    ],
  };
}

export function mixedEdition(): Edition {
  return {
    issuer: mixedIssuer,
    number: mixedEditionNumber,
    starts: mixedStart,
    ends: mixedEnd,
    services: [
      eastRoute(),
      ...Array.from({ length: 6 }, (_, index) => westPreview(index)),
    ],
  };
}

/** 小展厅的两张展签请求（共用 EAST-DEMO 的 [2,3] 小段）。 */
export function mixedCutRequest(destination: string = smallHall): CutRequest {
  return {
    edition: { issuer: mixedIssuer, number: mixedEditionNumber },
    destination,
    selections: [
      { service: 'EAST-DEMO', origin: mixedOrigin, boardAt: 1, leaveAt: 3 },
      { service: 'EAST-DEMO', origin: mixedOrigin, boardAt: 2, leaveAt: 4 },
    ],
  };
}

/** 旧版 XCVR 交接件使用的同形请求。 */
export function mixedReceiptRequest(destination: string = smallHall) {
  return mixedCutRequest(destination);
}

/** 绝不能出现在窄领用件可解码字节中的西厅站名/站码与东厅越界站名。 */
export function forbiddenStrings(): string[] {
  const edition = mixedEdition();
  const east = eastRoute();
  const inScopeEast = new Set(['EPARK', 'ERIVER', 'EYARD', 'EHALL']);
  const values: string[] = [];
  for (const service of edition.services) {
    for (const stop of service.marks) {
      if (service.id === east.id && inScopeEast.has(stop.station)) {
        continue;
      }
      values.push(stop.station, stop.name);
    }
    if (service.id !== east.id) {
      values.push(service.id, service.label);
    }
  }
  // EGATE 是东厅行程上但在两张展签范围之外的首站。
  values.push(east.marks[0].station, east.marks[0].name);
  return values;
}
