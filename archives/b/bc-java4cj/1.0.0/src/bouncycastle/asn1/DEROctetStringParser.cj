// DEROctetStringParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.DEROctetStringParser
// 模块: bouncycastle::asn1

use std::io

class DEROctetStringParser {

    public func getOctetStream(): InputStream {
    return stream
    }

    public func getLoadedObject(): ASN1Primitive {
    return new DEROctetString(stream.toByteArray())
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