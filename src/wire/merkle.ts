import { digest, digestSize, sameDigest } from './bytes.js';
import { fail } from './types.js';

/**
 * 有序 Merkle 树。
 *
 * 叶子是已经完成域分离的 32 字节摘要；树节点为 `SHA256(left || right)`。
 * 元素数量不是二的幂时，末尾未配对的节点原样提升，因此每条证明只携带
 * 真正需要的兄弟摘要，且证明长度随下标变化（编码时自带长度前缀）。
 */
export class MerkleTree {
  private readonly levels: readonly (readonly Buffer[])[];
  readonly root: Buffer;

  constructor(leaves: readonly Buffer[]) {
    if (leaves.length === 0) {
      fail('invalid', 'Merkle 树至少需要一个叶子');
    }
    const levels: Buffer[][] = [leaves.map(leaf => Buffer.from(leaf))];
    while (levels[levels.length - 1].length > 1) {
      const current = levels[levels.length - 1];
      const next: Buffer[] = [];
      for (let i = 0; i < current.length; i += 2) {
        if (i + 1 < current.length) {
          next.push(digest(Buffer.concat([current[i], current[i + 1]])));
        } else {
          next.push(Buffer.from(current[i]));
        }
      }
      levels.push(next);
    }
    this.levels = levels;
    this.root = Buffer.from(levels[levels.length - 1][0]);
  }

  /** 自底向上的兄弟节点路径；提升的孤立节点不产生证明项。 */
  proof(index: number): Buffer[] {
    if (!Number.isSafeInteger(index) || index < 0 || index >= this.levels[0].length) {
      fail('invalid', 'Merkle 叶子下标超出范围');
    }
    const path: Buffer[] = [];
    let cursor = index;
    for (let level = 0; level < this.levels.length - 1; level += 1) {
      const count = this.levels[level].length;
      if (cursor % 2 === 0) {
        if (cursor + 1 < count) {
          path.push(Buffer.from(this.levels[level][cursor + 1]));
        }
      } else {
        path.push(Buffer.from(this.levels[level][cursor - 1]));
      }
      cursor = Math.floor(cursor / 2);
    }
    return path;
  }
}

/**
 * 不依赖建树结果的路径核验：按叶子总数复刻各层配对形状。
 * 方向由叶子下标在每层的奇偶决定，调用方无需传入方向位。
 */
export function verifyMerklePath(
  leafCount: number,
  index: number,
  leaf: Buffer,
  path: readonly Buffer[],
  root: Buffer,
): boolean {
  if (!Number.isSafeInteger(leafCount) || leafCount <= 0
      || !Number.isSafeInteger(index) || index < 0 || index >= leafCount) {
    return false;
  }
  let node = Buffer.from(leaf);
  let cursor = index;
  let count = leafCount;
  let used = 0;
  while (count > 1) {
    const hasSibling = cursor % 2 === 1 || cursor + 1 < count;
    if (hasSibling) {
      if (used >= path.length) {
        return false;
      }
      const sibling = path[used];
      if (!Buffer.isBuffer(sibling) || sibling.length !== digestSize) {
        return false;
      }
      node = cursor % 2 === 0
        ? digest(Buffer.concat([node, sibling]))
        : digest(Buffer.concat([sibling, node]));
      used += 1;
    }
    cursor = Math.floor(cursor / 2);
    count = Math.ceil(count / 2);
  }
  return used === path.length && sameDigest(node, root);
}
