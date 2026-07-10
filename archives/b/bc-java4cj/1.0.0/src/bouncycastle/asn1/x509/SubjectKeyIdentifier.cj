// SubjectKeyIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.SubjectKeyIdentifier
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::util::Arrays

class SubjectKeyIdentifier {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): SubjectKeyIdentifier {
    return getInstance(ASN1OctetString.getInstance(obj, explicit))
    }

    static public func fromExtensions(extensions: Extensions): SubjectKeyIdentifier {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.subjectKeyIdentifier))
    }

    public func getKeyIdentifier(): Array<Int8> {
    return Arrays.clone(keyidentifier)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DEROctetString(getKeyIdentifier())
    }

}