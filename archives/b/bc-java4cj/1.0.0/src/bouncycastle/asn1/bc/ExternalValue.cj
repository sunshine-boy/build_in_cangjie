// ExternalValue.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.ExternalValue
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::util::Arrays

class ExternalValue {

    static public func getInstance(o: Any): ExternalValue {
    if (o instanceof ExternalValue)        {
            return (ExternalValue) {
        o
    }
    else if (o != null)        {
            return new ExternalValue(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getLocation(): GeneralName {
    return location.getNames()[0]
    }

    public func getLocations(): Array<GeneralName> {
    return location.getNames()
    }

    public func getHashAlg(): AlgorithmIdentifier {
    return hashAlg
    }

    public func getHashValue(): Array<Int8> {
    return Arrays.clone(hashValue)
    }

    public func getHashVal(): ASN1BitString {
    return DERBitString(hashValue)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(location)
    v.append(hashAlg)
    v.append(new DEROctetString(hashValue))
    return DERSequence(v)
    }

}