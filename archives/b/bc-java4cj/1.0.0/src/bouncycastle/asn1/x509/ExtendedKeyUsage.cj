// ExtendedKeyUsage.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.ExtendedKeyUsage
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use std::collection

class ExtendedKeyUsage {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): ExtendedKeyUsage {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    static public func fromExtensions(extensions: Extensions): ExtendedKeyUsage {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.extendedKeyUsage))
    }

    public func hasKeyPurposeId(keyPurposeId: KeyPurposeId): Bool {
    return (usageTable[keyPurposeId] != null)
    }

    public func getUsages(): Array<KeyPurposeId> {
    let temp: Array<KeyPurposeId> = Array<KeyPurposeId>(seq.size)
    let i: Int64 = 0
    var it = seq.getObjects()
    while (it.hasMoreElements()) {
        )
        )        {
            temp[i++] = KeyPurposeId.getInstance(it.nextElement(
    }
    return temp
    }

    public func size(): Int64 {
    return usageTable.size
    }

    public func toASN1Primitive(): ASN1Primitive {
    return seq
    }

}