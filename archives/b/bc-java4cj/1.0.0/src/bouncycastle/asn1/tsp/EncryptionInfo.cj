// EncryptionInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.EncryptionInfo
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DLSequence

class EncryptionInfo {

    static public func getInstance(obj: final ASN1Object): EncryptionInfo {
    return getInstance((Object)obj)
    }

    public func getEncryptionInfoType(): ASN1ObjectIdentifier {
    return encryptionInfoType
    }

    public func getEncryptionInfoValue(): ASN1Encodable {
    return encryptionInfoValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DLSequence(encryptionInfoType, encryptionInfoValue)
    }

}