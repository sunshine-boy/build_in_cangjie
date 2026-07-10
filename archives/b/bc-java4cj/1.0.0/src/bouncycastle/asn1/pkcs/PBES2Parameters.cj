// PBES2Parameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.PBES2Parameters
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class PBES2Parameters {

    static public func getInstance(obj: Any): PBES2Parameters {
    if (obj instanceof PBES2Parameters)        {
            return (PBES2Parameters) {
        obj
    }
    if (obj != null)        {
            return new PBES2Parameters(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getKeyDerivationFunc(): KeyDerivationFunc {
    return func
    }

    public func getEncryptionScheme(): EncryptionScheme {
    return scheme
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(func, scheme)
    }

}