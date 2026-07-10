// CompressedDataParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.CompressedDataParser
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::io

class CompressedDataParser {

    public func getVersion(): ASN1Integer {
    return _version
    }

    public func getCompressionAlgorithmIdentifier(): AlgorithmIdentifier {
    return _compressionAlgorithm
    }

    public func getEncapContentInfo(): ContentInfoParser {
    return _encapContentInfo
    }

}