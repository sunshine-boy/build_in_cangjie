// ASN1StreamParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1StreamParser
// 模块: bouncycastle::asn1

use std::io

class ASN1StreamParser {

    public func readObject(): ASN1Encodable {
    let tagHdr: Int64 = _in.read()
    if (tagHdr < 0) {
        return null
    }
    return implParseObject(tagHdr)
    }

    public func set00Check(enabled: Bool) {
    if (_in instanceof IndefiniteLengthInputStream)        {
            ((IndefiniteLengthInputStream)_in).setEofOn00(enabled) {
    }
    }

}