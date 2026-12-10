import { lstat } from 'node:fs/promises';
import { compareEditions } from './catalog/transition.js';
import { survey, extractFrame } from './wire/projection.js';
import { EditionBook } from './catalog/edition-book.js';
import { readLocal, writeLocal } from './handover/files.js';
import { jsonLimit, parseJson, readEdition, readReceiptRequest, readTransition, readWindow } from './handover/input.js';
import { makeReceipt, receiptLimit, verifyReceipt } from './handover/receipt.js';
import {
  cutLimit,
  cutRegistrationForBook,
  makeCut,
  parseRegisteredAnchor,
  verifyCut,
} from './handover/cut.js';
import { findJourneys } from './journey/display.js';
import { encodeEdition, inspectEdition } from './wire/edition.js';
import { ExhibitFault, fail, limits } from './wire/types.js';

const help = `铁路展馆的离线展册工具
  pack <展册 JSON> <展册文件>
  inspect <展册文件>
  survey <展册文件>
  extract <展册文件> <行程编号> <输出帧文件>
  compare <换版 JSON> <旧展册文件> <新展册文件>
  find <查询 JSON> <展册文件> [另一展册文件...]
  make-receipt <请求 JSON> <展册文件> <交接件文件>
  verify-receipt <交接件文件>
  make-cut <领用请求 JSON> <展册文件> <窄领用件文件>
  verify-cut <窄领用件文件> [登记来源标识或已登记展册文件]
  cut-anchor <展册文件>
日期可写成 YYYY-MM-DD 或自 2026 年 1 月 1 日起的天数。`;

function expect(args: string[], count: number): void {
  if (args.length !== count) {
    fail('invalid', '命令参数数量不符，使用 --help 查看用法');
  }
}

async function loadBook(paths: string[]): Promise<EditionBook> {
  if (paths.length === 0 || paths.length > 24) {
    fail('invalid', '查询需要 1 至 24 册');
  }
  const book = new EditionBook();
  for (const path of paths) {
    book.publish(await readLocal(path, limits.packetBytes));
  }
  return book;
}

async function execute(args: string[]): Promise<unknown> {
  const [command, ...inputs] = args;
  switch (command) {
    case 'pack': {
      expect(inputs, 2);
      const [path, destination] = inputs;
      const value = readEdition(parseJson(await readLocal(path, jsonLimit)));
      const bytes = encodeEdition(value);
      const publication = new EditionBook().publish(bytes);
      await writeLocal(destination, bytes);
      return publication;
    }
    case 'inspect':
      expect(inputs, 1);
      return inspectEdition(await readLocal(inputs[0], limits.packetBytes));
    case 'survey':
      expect(inputs, 1);
      return survey(await readLocal(inputs[0], limits.packetBytes));
    case 'extract': {
      expect(inputs, 3);
      const [path, service, destination] = inputs;
      const { bytes, ...evidence } = extractFrame(await readLocal(path, limits.packetBytes), { service });
      await writeLocal(destination, bytes);
      return evidence;
    }
    case 'compare': {
      expect(inputs, 3);
      const [path, ...editions] = inputs;
      const book = await loadBook(editions);
      const query = readTransition(parseJson(await readLocal(path, jsonLimit)));
      return compareEditions(book, query);
    }
    case 'find': {
      const [query, ...books] = inputs;
      const book = await loadBook(books);
      return findJourneys(book, readWindow(parseJson(await readLocal(query, jsonLimit))));
    }
    case 'make-receipt': {
      expect(inputs, 3);
      const [request, edition, destination] = inputs;
      const book = await loadBook([edition]);
      const bytes = makeReceipt(book, readReceiptRequest(parseJson(await readLocal(request, jsonLimit))));
      const proof = verifyReceipt(bytes);
      await writeLocal(destination, bytes);
      return proof;
    }
    case 'verify-receipt':
      expect(inputs, 1);
      return verifyReceipt(await readLocal(inputs[0], receiptLimit));
    case 'make-cut':
    case 'make-cut-receipt':
    case 'make-slip':
    case 'make-narrow':
    case 'make-narrow-receipt':
    case 'make-claim': {
      expect(inputs, 3);
      const [requestPath, edition, destination] = inputs;
      const book = await loadBook([edition]);
      const request = readReceiptRequest(parseJson(await readLocal(requestPath, jsonLimit)));
      const bytes = makeCut(book, request);
      const proof = verifyCut(bytes);
      await writeLocal(destination, bytes);
      return proof;
    }
    case 'verify-cut':
    case 'verify-cut-receipt':
    case 'verify-slip':
    case 'verify-narrow':
    case 'verify-narrow-receipt':
    case 'verify-claim': {
      if (inputs.length !== 1 && inputs.length !== 2) {
        fail('invalid', '命令参数数量不符，使用 --help 查看用法');
      }
      const [piecePath, registered] = inputs;
      const bytes = await readLocal(piecePath, cutLimit);
      let anchor: Buffer | undefined;
      if (registered !== undefined) {
        if (/^[0-9a-fA-F]{64}$/.test(registered)) {
          anchor = parseRegisteredAnchor(registered);
        } else {
          try {
            await lstat(registered);
          } catch {
            fail('invalid', '登记来源标识应为 64 位十六进制摘要，或指向已登记展册文件的路径');
          }
          const bookBytes = await readLocal(registered, limits.packetBytes);
          anchor = Buffer.from(cutRegistrationForBook(bookBytes).sourceAnchor, 'hex');
        }
      }
      return verifyCut(bytes, anchor);
    }
    case 'cut-anchor':
    case 'anchor-cut': {
      expect(inputs, 1);
      const [editionPath] = inputs;
      return cutRegistrationForBook(await readLocal(editionPath, limits.packetBytes));
    }
    default:
      fail('invalid', '未找到此命令，使用 --help 查看用法');
  }
}

const args = process.argv.slice(2);
if (!args.length || args[0] === '--help') {
  console.log(help);
} else {
  try {
    console.log(JSON.stringify(await execute(args), null, 2));
  } catch (error) {
    const code = error instanceof ExhibitFault ? error.kind : 'io';
    const at = error instanceof ExhibitFault ? error.at : undefined;
    const message = error instanceof Error ? error.message : String(error);
    console.error(JSON.stringify({ code, message, ...(at === undefined ? {} : { at }) }));
    process.exitCode = 1;
  }
}
