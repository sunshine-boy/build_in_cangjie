// DhSigStatic.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.DhSigStatic
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::util::Arrays

class DhSigStatic {

    static public func getInstance(o: Any): DhSigStatic {
    if (o instanceof DhSigStatic)        {
            return (DhSigStatic) {
        o
    }
    else if (o != null)        {
            return new DhSigStatic(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getIssuerAndSerial(): IssuerAndSerialNumber {
    return issuerAndSerial
    }

    public func getHashValue(): Array<Int8> {
    return Arrays.clone(hashValue.getOctets())
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (issuerAndSerial != null)        {
            v.add(issuerAndSerial) {
    }
    v.append(hashValue)
    return DERSequence(v)
    }

}