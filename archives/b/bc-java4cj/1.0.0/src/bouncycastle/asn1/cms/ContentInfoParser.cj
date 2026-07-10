// ContentInfoParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.ContentInfoParser
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1TaggedObjectParser
use bouncycastle::asn1::ASN1Util
use std::io

class ContentInfoParser {

    public func getContentType(): ASN1ObjectIdentifier {
    return contentType
    }

    public func getContent(tag: Int64): ASN1Encodable {
    if (content != null)        {
            // TODO[cms] Ideally we could enforce the claimed tag
//            return ASN1Util.parseContextBaseUniversal(content, 0, true, tag);
            return ASN1Util.parseExplicitContextBaseObject(content, 0) {
    }
    return null
    }

}