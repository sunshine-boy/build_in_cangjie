// ConstructedOctetStream.cj — 自动翻译
// 源: org.bouncycastle.asn1.ConstructedOctetStream
// 模块: bouncycastle::asn1

use std::io

class ConstructedOctetStream {

    public func read(b: Array<Int8>, off: Int64, len: Int64): Int64 {
    if (_currentStream == null)        {
            if (!_first)
            {
                return -1;
            }

            ASN1OctetStringParser next = getNextParser();
            if (next == null)
            {
                return -1;
            }

            _first = false;
            _currentStream = next.getOctetStream() {
    }
    let totalRead: Int64 = 0
    while ()        {
            int numRead = _currentStream.read(b, off + totalRead, len - totalRead)) {
        totalRead += numRead
        if (totalRead == len) {
            return totalRead
        }
        }
            else
            {                ASN1OctetStringParser next = getNextParser()
        if (next == null) {
            _currentStream = null;
                    return totalRead < 1 ? -1 : totalRead
        }
        _currentStream = next.getOctetStream()
        }
        if (numRead >= 0
    }
    }

    public func getNextParser(): ASN1OctetStringParser {
    let asn1Obj: ASN1Encodable = _parser.readObject()
    if (asn1Obj == null) {
        return null
    }
    if (asn1Obj instanceof ASN1OctetStringParser)        {
            return (ASN1OctetStringParser) {
        asn1Obj
    }
    throw new IOException("unknown object encountered: " + asn1Obj.type)
    }

}