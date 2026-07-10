// SMimeParserProvider.cj — 自动翻译
// 源: org.bouncycastle.mime.smime.SMimeParserProvider
// 模块: bouncycastle::mime::smime

use bouncycastle::mime::BasicMimeParser
use bouncycastle::mime::Headers
use bouncycastle::mime::MimeParser
use bouncycastle::mime::MimeParserProvider
use bouncycastle::operator::DigestCalculatorProvider
use std::io

class SMimeParserProvider {

    public func createParser(source: InputStream): MimeParser {
    return new BasicMimeParser(new SMimeParserContext(defaultContentTransferEncoding, digestCalculatorProvider),            SMimeUtils.autoBuffer(source))
    }

}