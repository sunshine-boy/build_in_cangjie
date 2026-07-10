// SMimeParserContext.cj — 自动翻译
// 源: org.bouncycastle.mime.smime.SMimeParserContext
// 模块: bouncycastle::mime::smime

use bouncycastle::mime::MimeParserContext
use bouncycastle::operator::DigestCalculatorProvider

class SMimeParserContext {

    public func getDefaultContentTransferEncoding(): String {
    return defaultContentTransferEncoding
    }

    public func getDigestCalculatorProvider(): DigestCalculatorProvider {
    return digestCalculatorProvider
    }

}