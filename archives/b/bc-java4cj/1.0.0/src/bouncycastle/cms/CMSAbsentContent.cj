// CMSAbsentContent.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAbsentContent
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use std::io

class representing {

    public func getInputStream(): InputStream {
    return null
    }

    public func write(zOut: OutputStream) {
    // do nothing
    }

    public func getContent(): Any {
    return null
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return type
    }

}