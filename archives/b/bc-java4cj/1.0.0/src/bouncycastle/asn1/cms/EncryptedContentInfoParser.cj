// EncryptedContentInfoParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.EncryptedContentInfoParser
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1TaggedObjectParser
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::io

class EncryptedContentInfoParser {

    public func getContentType(): ASN1ObjectIdentifier {
    return _contentType
    }

    public func getContentEncryptionAlgorithm(): AlgorithmIdentifier {
    return _contentEncryptionAlgorithm
    }

    public func getEncryptedContent(tag: Int64): ASN1Encodable {
    return ASN1Util.parseContextBaseUniversal(_encryptedContent, 0, false, tag)
    }

}