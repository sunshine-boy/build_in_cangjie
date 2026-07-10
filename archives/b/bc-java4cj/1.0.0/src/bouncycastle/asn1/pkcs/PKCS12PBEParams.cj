// PKCS12PBEParams.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.PKCS12PBEParams
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use std::math

class PKCS12PBEParams {

    static public func getInstance(obj: Any): PKCS12PBEParams {
    if (obj instanceof PKCS12PBEParams)        {
            return (PKCS12PBEParams) {
        obj
    }
    else if (obj != null)        {
            return new PKCS12PBEParams(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getIterations(): BigInt {
    return iterations.getValue()
    }

    public func getIV(): Array<Int8> {
    return iv.getOctets()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(iv, iterations)
    }

}