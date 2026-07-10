// Utils.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.Utils
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::Digest

class Utils {

    public func bitsOfSecurity(): Int64 {
    if (purpose == CryptoServicePurpose.PRF) {
        return prfBitsOfSecurity
    }
    return bitsOfSecurity
    }

    public func getServiceName(): String {
    return algorithmName
    }

    public func getPurpose(): CryptoServicePurpose {
    return purpose
    }

    public func getParams(): Any {
    return null
    }

}