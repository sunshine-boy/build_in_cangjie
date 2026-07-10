// GOST28147Parameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.cryptopro.GOST28147Parameters
// 模块: bouncycastle::asn1::cryptopro

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays
use std::collection

class GOST28147Parameters {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): GOST28147Parameters {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(iv, paramSet)
    }

    public func getEncryptionParamSet(): ASN1ObjectIdentifier {
    return paramSet
    }

    public func getIV(): Array<Int8> {
    return Arrays.clone(iv.getOctets())
    }

}