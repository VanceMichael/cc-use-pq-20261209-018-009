import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digest } from '../src/wire/bytes.js';
import { MerkleTree, verifyMerklePath } from '../src/wire/merkle.js';

function leaf(value: number): Buffer {
  return digest(Buffer.from([0x4d, value & 0xff]));
}

test('任意叶子数量的有序 Merkle 证明都能按下标核验', () => {
  for (const n of [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 127, 128, 256]) {
    if (n === 0) {
      assert.throws(() => new MerkleTree([]), /至少需要一个叶子/);
      continue;
    }
    const leaves = Array.from({ length: n }, (_, i) => leaf(i));
    const tree = new MerkleTree(leaves);
    for (let i = 0; i < n; i += 1) {
      const path = tree.proof(i);
      assert.equal(verifyMerklePath(n, i, leaves[i], path, tree.root), true, `n=${n} i=${i}`);
    }
    // 篡改任意叶子或路径都不能通过。
    const target = Math.min(n - 1, 2);
    const path = tree.proof(target);
    assert.equal(verifyMerklePath(n, target, leaf(999), path, tree.root), false);
    if (path.length > 0) {
      const forged = [...path];
      forged[0] = digest(Buffer.from('forged-sibling'));
      assert.equal(verifyMerklePath(n, target, leaves[target], forged, tree.root), false);
    }
    assert.equal(verifyMerklePath(n, -1, leaves[0], tree.proof(0), tree.root), false);
    assert.equal(verifyMerklePath(n, n, leaves[0], tree.proof(0), tree.root), false);
  }
});

test('不同叶子集合产生不同根，证明不能跨树复用', () => {
  const a = new MerkleTree([leaf(1), leaf(2), leaf(3)]);
  const b = new MerkleTree([leaf(1), leaf(2), leaf(4)]);
  assert.notEqual(a.root.toString('hex'), b.root.toString('hex'));
  const path = a.proof(2);
  assert.equal(verifyMerklePath(3, 2, leaf(3), path, b.root), false);
});
