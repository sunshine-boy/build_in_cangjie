// CMSProcessableByteArray.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSProcessableByteArray
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::util::Arrays
use std::io

class for {

    public func getInputStream(): InputStream {
    return ByteArrayInputStream(bytes)
    }

    public func write(zOut: OutputStream) {
    zOut.write(bytes)
    }

    public func getContent(): Any {
    return Arrays.clone(bytes)
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return type
    }

}