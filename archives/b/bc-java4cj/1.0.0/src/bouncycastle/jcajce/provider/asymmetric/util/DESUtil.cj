// DESUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.DESUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::util::Strings
use std::collection

class DESUtil {

    static public func isDES(algorithmID: String): Bool {
    let name: String = Strings.toUpperCase(algorithmID)
    return des.contains(name)
    }

    static public func setOddParity(bytes: Array<Int8>) {
    for (i in 0..bytes.size) {
        let b: Int64 = bytes[i]
        bytes[i] = (byte)((b & 0xfe) |                            ((((b >> 1) ^                            (b >> 2) ^                            (b >> 3) ^                            (b >> 4) ^                            (b >> 5) ^                            (b >> 6) ^                            (b >> 7)) ^ 0x01) & 0x01))
    }
    }

}