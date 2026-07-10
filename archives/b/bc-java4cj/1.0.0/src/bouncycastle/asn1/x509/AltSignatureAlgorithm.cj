// AltSignatureAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.AltSignatureAlgorithm
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject

class AltSignatureAlgorithm {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): AltSignatureAlgorithm {
    return getInstance(AlgorithmIdentifier.getInstance(obj, explicit))
    }

    static public func fromExtensions(extensions: Extensions): AltSignatureAlgorithm {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.altSignatureAlgorithm))
    }

    public func getAlgorithm(): AlgorithmIdentifier {
    return algorithm
    }

    public func toASN1Primitive(): ASN1Primitive {
    return algorithm.toASN1Primitive()
    }

}