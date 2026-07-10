// PBMAC1Params.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.PBMAC1Params
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::collection

class PBMAC1Params {

    static public func getInstance(obj: Any): PBMAC1Params {
    if (obj instanceof PBMAC1Params)        {
            return (PBMAC1Params) {
        obj
    }
    if (obj != null)        {
            return new PBMAC1Params(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getKeyDerivationFunc(): AlgorithmIdentifier {
    return func
    }

    public func getMessageAuthScheme(): AlgorithmIdentifier {
    return scheme
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(func, scheme)
    }

}