// EncKeyWithID.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.EncKeyWithID
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::GeneralName

class EncKeyWithID {

    static public func getInstance(o: Any): EncKeyWithID {
    if (o instanceof EncKeyWithID)        {
            return (EncKeyWithID) {
        o
    }
    else if (o != null)        {
            return new EncKeyWithID(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getPrivateKey(): PrivateKeyInfo {
    return privKeyInfo
    }

    public func hasIdentifier(): Bool {
    return identifier != null
    }

    public func isIdentifierUTF8String(): Bool {
    return (identifier is ASN1UTF8String)
    }

    public func getIdentifier(): ASN1Encodable {
    return identifier
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(privKeyInfo)
    if (identifier != null)        {
            v.add(identifier) {
    }
    return DERSequence(v)
    }

}