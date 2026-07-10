// VPKCRequestData.cj — 自动翻译
// 源: org.bouncycastle.dvcs.VPKCRequestData
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::dvcs::Data
use bouncycastle::asn1::dvcs::TargetEtcChain
use std::collection

interface VPKCRequestData {

    public func getCerts(): Array {
    return Collections.unmodifiableList(chains)
    }

}