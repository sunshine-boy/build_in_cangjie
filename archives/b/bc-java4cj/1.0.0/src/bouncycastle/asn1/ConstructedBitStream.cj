// ConstructedBitStream.cj — 自动翻译
// 源: org.bouncycastle.asn1.ConstructedBitStream
// 模块: bouncycastle::asn1

use std::io

class ConstructedBitStream {

    public func read(b: Array<Int8>, off: Int64, len: Int64): Int64 {
    if (_currentStream == null)        {
            if (!_first)
            {
                return -1;
            }

            _currentParser = getNextParser();
            if (_currentParser == null)
            {
                return -1;
            }

            _first = false;
            _currentStream = _currentParser.getBitStream() {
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
            {                _padBits = _currentParser.getPadBits()
        _currentParser = getNextParser()
        if (_currentParser == null) {
            _currentStream = null;
                    return totalRead < 1 ? -1 : totalRead
        }
        _currentStream = _currentParser.getBitStream()
        }
        if (numRead >= 0
    }
    }

    public func getNextParser(): ASN1BitStringParser {
    let asn1Obj: ASN1Encodable = _parser.readObject()
    if (asn1Obj == null)        {
            if (_octetAligned && _padBits != 0)
            {
                throw new IOException("expected octet-aligned bitstring, but found padBits: " + _padBits) {
        ;
            }

            return null
    }
    if (asn1Obj instanceof ASN1BitStringParser)        {
            if (_padBits != 0)
            {
                throw new IOException("only the last nested bitstring can have padding");
            }

            return (ASN1BitStringParser) {
        asn1Obj
    }
    throw new IOException("unknown object encountered: " + asn1Obj.type)
    }

}