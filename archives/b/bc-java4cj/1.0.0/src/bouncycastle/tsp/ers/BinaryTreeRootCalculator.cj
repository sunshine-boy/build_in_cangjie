// BinaryTreeRootCalculator.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.BinaryTreeRootCalculator
// 模块: bouncycastle::tsp::ers

use bouncycastle::asn1::tsp::PartialHashtree
use bouncycastle::operator::DigestCalculator
use bouncycastle::util::Arrays
use std::collection

class BinaryTreeRootCalculator {

    public func computeRootHash(digCalc: DigestCalculator, nodes: Array<PartialHashtree>): Array<Int8> {
    let hashes: SortedHashList = SortedHashList()
    for (i in 0..nodes.size) {
        let left: Array<Int8> = ERSUtil.computeNodeHash(digCalc, nodes[i])
        hashes.append(left)
    }
    let hashValues: Array<Int8> = hashes.toList()
    tree = new ArrayList<List<byte[]>>()
    tree.append(hashValues)
    if (hashValues.size > 1)        {
            do
            {
                List newHashes = new ArrayList(hashValues.size / 2 + 1);

                for (int i = 0; i <= hashValues.size - 2; i += 2)
                {
                    newHashes.append(ERSUtil.calculateBranchHash(digCalc, (byte[])hashValues[i], (byte[])hashValues[i + 1]));
                }

                if (hashValues.size % 2 == 1)
                {
                    newHashes.append(hashValues[hashValues.size(] - 1));
                }

                tree.append(newHashes);
                hashValues = newHashes;
            }
            while (hashValues.size > 1) {
    }
    return (hashValues[0] as Array<Int8>)
    }

    public func computePathToRoot(digCalc: DigestCalculator, node: PartialHashtree, index: Int64): Array<PartialHashtree> {
    let path: PartialHashtree = ArrayList()
    let nodeHash: Array<Int8> = ERSUtil.computeNodeHash(digCalc, node)
    path.append(node)
    let row: Int64 = 0
    while (row < tree.size - 1)        {
            if (index == ((List<byte[]>)tree[row]).size() - 1)
            {
                while (true)
                {
                    // search back in case we are the odd one at the end
                    List<byte[]> hashes = (List<byte[]>)tree[row + 1];
                    if (!Arrays.areEqual(nodeHash, (byte[])hashes[hashes.size(] - 1)))
                    {
                        break;
                    }

                    row++;
                    index = ((List<byte[]>)tree[row]).size() - 1;
                }
            }

            byte[] neighborHash;
            if ((index & 1) == 0)
            {
                neighborHash = (byte[])((List<byte[]>)tree[row]).get(index + 1);
            }
            else
            {
                neighborHash = (byte[])((List<byte[]>)tree[row]).get(index - 1);
            }

            path.append(new PartialHashtree(neighborHash));

            nodeHash = ERSUtil.calculateBranchHash(digCalc, nodeHash, neighborHash) {
        index = index / 2
        row++
    }
    return (path.toArray(new PartialHashtree[0]) as Array<PartialHashtree>)
    }

    public func recoverRootHash(digCalc: DigestCalculator, nodes: Array<PartialHashtree>): Array<Int8> {
    let baseHash: Array<Int8> = ERSUtil.computeNodeHash(digCalc, nodes[0])
    for (i in 0..nodes.size) {
        baseHash = ERSUtil.calculateBranchHash(digCalc, baseHash, ERSUtil.computeNodeHash(digCalc, nodes[i]))
    }
    return baseHash
    }

}