// BEROctetStringParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.BEROctetStringParser
// 模块: bouncycastle::asn1

use bouncycastle::util::io::Streams
use std::io

class BEROctetStringParser {

    public func getOctetStream(): InputStream {
    return ConstructedOctetStream(_parser)
    }

    public func getLoadedObject(): ASN1Primitive {
    return parse(_parser)
    }

    public func toASN1Primitive(): ASN1Primitive {
    try        {
            return getLoadedObject();
        }
    catch (IOException e)        {
            throw new ASN1ParsingException("IOException converting stream to byte array: " + e.getMessage(), e);
        }
    }

}