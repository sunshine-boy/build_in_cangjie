// SMIMECapabilityVector.cj — 自动翻译
// 源: org.bouncycastle.asn1.smime.SMIMECapabilityVector
// 模块: bouncycastle::asn1::smime

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERSequence

class SMIMECapabilityVector {

    public func addCapability(capability: ASN1ObjectIdentifier) {
    capabilities.append(new DERSequence(capability))
    }

    public func toASN1EncodableVector(): ASN1EncodableVector {
    return capabilities
    }

}