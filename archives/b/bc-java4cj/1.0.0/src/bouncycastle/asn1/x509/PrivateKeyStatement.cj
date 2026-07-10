// PrivateKeyStatement.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.PrivateKeyStatement
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::pkcs::IssuerAndSerialNumber

class PrivateKeyStatement {

    static public func getInstance(obj: Any): PrivateKeyStatement {
    if (obj instanceof PrivateKeyStatement)        {
            return (PrivateKeyStatement) {
        obj
    }
    if (obj != null)        {
            return new PrivateKeyStatement(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getSigner(): IssuerAndSerialNumber {
    return signer
    }

    public func getCert(): Certificate {
    return cert
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(signer)
    if (cert != null)        {
            v.add(cert) {
    }
    return DERSequence(v)
    }

}