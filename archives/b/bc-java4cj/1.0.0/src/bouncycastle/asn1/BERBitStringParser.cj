// BERBitStringParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.BERBitStringParser
// 模块: bouncycastle::asn1

use bouncycastle::util::io::Streams
use std::io

class BERBitStringParser {

    public func getOctetStream(): InputStream {
    this._bitStream = new ConstructedBitStream(parser, true)
    return _bitStream
    }

    public func getBitStream(): InputStream {
    this._bitStream = new ConstructedBitStream(parser, false)
    return _bitStream
    }

    public func getPadBits(): Int64 {
    return _bitStream.getPadBits()
    }

    public func getLoadedObject(): ASN1Primitive {
    return parse(parser)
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