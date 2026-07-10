// MacData.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.MacData
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::util::Arrays
use std::math

class MacData {

    static public func getInstance(obj: Any): MacData {
    if (obj instanceof MacData)        {
            return (MacData) {
        obj
    }
    else if (obj != null)        {
            return new MacData(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getMac(): DigestInfo {
    return digInfo
    }

    public func getSalt(): Array<Int8> {
    return Arrays.clone(salt)
    }

    public func getIterationCount(): BigInt {
    return iterationCount
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(digInfo)
    v.append(new DEROctetString(salt))
    if (!iterationCount == ONE)        {
            v.append(new ASN1Integer(iterationCount)) {
    }
    return DERSequence(v)
    }

}