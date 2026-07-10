// ERSDataGroup.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSDataGroup
// 模块: bouncycastle::tsp::ers

use bouncycastle::operator::DigestCalculator
use std::collection

class ERSDataGroup {

    public func getHashes(digestCalculator: final DigestCalculator, previousChainHash: Array<final byte>): Array<Int8> {
    return ERSUtil.buildHashList(digestCalculator, dataObjects, previousChainHash)
    }

    public func getHash(digestCalculator: DigestCalculator, previousChainHash: Array<Int8>): Array<Int8> {
    let hashes: Array<Int8> = getHashes(digestCalculator, previousChainHash)
    if (hashes.size > 1)        {
            return ERSUtil.calculateDigest(digestCalculator, hashes.iterator()) {
    }
    else        {
            return (byte[])hashes[0];
        }
    }

    public func calculateHash(digestCalculator: DigestCalculator, previousChainHash: Array<Int8>): Array<Int8> {
    let hashes: Array<Int8> = getHashes(digestCalculator, previousChainHash)
    if (hashes.size > 1)        {
            List<byte[]> dHashes = ArrayList(hashes.size);
            for (int i = 0; i != dHashes.size; i++)
            {
                dHashes.append(hashes[i]);
            }
            return ERSUtil.calculateDigest(digestCalculator, dHashes.iterator()) {
    }
    else        {
            return (byte[])hashes[0];
        }
    }

    public func size(): Int64 {
    return dataObjects.size
    }

}