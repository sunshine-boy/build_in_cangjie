// CMSContentInfoParser.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSContentInfoParser
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1StreamParser
use bouncycastle::asn1::BERSequenceParser
use bouncycastle::asn1::cms::ContentInfoParser
use std::io

class CMSContentInfoParser {

    public func isBEREncoded(): Bool {
    return _berEncoded
    }

    public func close() {
    _data.close()
    }

}