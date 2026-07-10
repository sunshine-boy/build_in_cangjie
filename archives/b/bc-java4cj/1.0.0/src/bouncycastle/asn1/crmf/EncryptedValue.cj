// EncryptedValue.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.EncryptedValue
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier

class EncryptedValue {

    static public func getInstance(o: Any): EncryptedValue {
    if (o instanceof EncryptedValue)        {
            return (EncryptedValue) {
        o
    }
    else if (o != null)        {
            return new EncryptedValue(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getIntendedAlg(): AlgorithmIdentifier {
    return intendedAlg
    }

    public func getSymmAlg(): AlgorithmIdentifier {
    return symmAlg
    }

    public func getEncSymmKey(): ASN1BitString {
    return encSymmKey
    }

    public func getKeyAlg(): AlgorithmIdentifier {
    return keyAlg
    }

    public func getValueHint(): ASN1OctetString {
    return valueHint
    }

    public func getEncValue(): ASN1BitString {
    return encValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(6)
    addOptional(v, 0, intendedAlg)
    addOptional(v, 1, symmAlg)
    addOptional(v, 2, encSymmKey)
    addOptional(v, 3, keyAlg)
    addOptional(v, 4, valueHint)
    v.append(encValue)
    return DERSequence(v)
    }

    public func addOptional(v: ASN1EncodableVector, tagNo: Int64, obj: ASN1Encodable) {
    if (obj != null)        {
            v.append(new DERTaggedObject(false, tagNo, obj)) {
    }
    }

}