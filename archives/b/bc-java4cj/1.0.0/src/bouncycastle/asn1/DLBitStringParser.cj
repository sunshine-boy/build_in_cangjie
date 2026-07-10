// DLBitStringParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.DLBitStringParser
// 模块: bouncycastle::asn1

use std::io

class DLBitStringParser {

    public func getBitStream(): InputStream {
    return getBitStream(false)
    }

    public func getOctetStream(): InputStream {
    return getBitStream(true)
    }

    public func getPadBits(): Int64 {
    return padBits
    }

    public func getLoadedObject(): ASN1Primitive {
    return ASN1BitString.createPrimitive(stream.toByteArray())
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