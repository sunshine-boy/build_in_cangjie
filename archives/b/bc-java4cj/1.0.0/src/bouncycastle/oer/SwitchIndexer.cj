// SwitchIndexer.cj — 自动翻译
// 源: org.bouncycastle.oer.SwitchIndexer
// 模块: bouncycastle::oer

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Sequence

class SwitchIndexer {

    public func get(index: Int64): ASN1Encodable {
    return sequence.getObjectAt(index)
    }

}