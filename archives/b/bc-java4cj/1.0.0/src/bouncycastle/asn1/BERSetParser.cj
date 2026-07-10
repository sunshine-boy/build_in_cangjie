// BERSetParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.BERSetParser
// 模块: bouncycastle::asn1

use std::io

class BERSetParser {

    public func readObject(): ASN1Encodable {
    return _parser.readObject()
    }

    public func getLoadedObject(): ASN1Primitive {
    return parse(_parser)
    }

    public func toASN1Primitive(): ASN1Primitive {
    try        {
            return getLoadedObject();
        }
    catch (IOException e)        {
            throw new ASN1ParsingException(e.getMessage(), e);
        }
    }

}