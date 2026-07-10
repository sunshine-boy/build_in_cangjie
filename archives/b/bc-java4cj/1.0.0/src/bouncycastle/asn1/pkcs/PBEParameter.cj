// PBEParameter.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.PBEParameter
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use std::math

class PBEParameter {

    static public func getInstance(obj: Any): PBEParameter {
    if (obj instanceof PBEParameter)        {
            return (PBEParameter) {
        obj
    }
    else if (obj != null)        {
            return new PBEParameter(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getIterationCount(): BigInt {
    return iterations.getValue()
    }

    public func getSalt(): Array<Int8> {
    return salt.getOctets()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(salt, iterations)
    }

}