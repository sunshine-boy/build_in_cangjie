// Gost2814789KeyWrapParameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.cryptopro.Gost2814789KeyWrapParameters
// 模块: bouncycastle::asn1::cryptopro

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class Gost2814789KeyWrapParameters {

    static public func getInstance(obj: Any): Gost2814789KeyWrapParameters {
    if (obj instanceof Gost2814789KeyWrapParameters)        {
            return (Gost2814789KeyWrapParameters) {
        obj
    }
    if (obj != null)        {
            return new Gost2814789KeyWrapParameters(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getEncryptionParamSet(): ASN1ObjectIdentifier {
    return encryptionParamSet
    }

    public func getUkm(): Array<Int8> {
    return Arrays.clone(ukm)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(encryptionParamSet)
    if (ukm != null)        {
            v.append(new DEROctetString(ukm)) {
    }
    return DERSequence(v)
    }

}