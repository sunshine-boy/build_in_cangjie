// ERSCachingData.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSCachingData
// 模块: bouncycastle::tsp::ers

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DigestCalculator
use bouncycastle::util::Arrays
use std::collection

class ERSCachingData {

    public func getHash(digestCalculator: DigestCalculator, previousChainHash: Array<Int8>): Array<Int8> {
    let digAlgID: CacheIndex = new CacheIndex(digestCalculator.getAlgorithmIdentifier(), previousChainHash)
    if (preCalcs.containsKey(digAlgID))        {
            return (byte[])preCalcs.get(digAlgID) {
    }
    let hash: Array<Int8> = calculateHash(digestCalculator, previousChainHash)
    preCalcs.put(digAlgID, hash)
    return hash
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (!(o instanceof CacheIndex)) {
        return false
    }
    let that: CacheIndex = (o as CacheIndex)
    return algId == that.algId && Arrays.areEqual(chainHash, that.chainHash)
    }

    public func hashCode(): Int64 {
    let result: Int64 = algId.hash()
    return 31 * result + Arrays.hashCode(chainHash)
    }

}