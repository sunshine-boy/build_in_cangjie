// ISOTrailers.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.ISOTrailers
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::Digest
use bouncycastle::util::Integers
use std::collection

class ISOTrailers {

    static public func getTrailer(digest: Digest): Int64 {
    return trailerMap[digest.getAlgorithmName(]).toInt64()
    // JDK 1.4 compatibility
    }

    static public func noTrailerAvailable(digest: Digest): Bool {
    return !trailerMap.containsKey(digest.getAlgorithmName())
    }

}