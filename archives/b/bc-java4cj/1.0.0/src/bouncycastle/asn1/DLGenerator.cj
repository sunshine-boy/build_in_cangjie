// DLGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.DLGenerator
// 模块: bouncycastle::asn1

use std::io

class for {

    public func getRawOutputStream(): OutputStream {
    return _out
    }

    static public func getLengthOctetCount(bodyLength: Int64): Int64 {
    if (bodyLength < 0)        {
            throw new IllegalArgumentException("bodyLength cannot be negative") {
    }
    if (bodyLength < 0x80) {
        return 1
    }
    let count: Int64 = 1
    let l: Int64 = bodyLength
    while (l != 0) {
        count++
        l >>>= 8
    }
    return count
    }

    static public func getDLEncodingLength(bodyLength: Int64): Int64 {
    return 1 + getLengthOctetCount(bodyLength) + bodyLength
    }

    public func writeHdr(tag: Int64, bodyLength: Int64) {
    _out.write(tag)
    writeLength(_out, bodyLength)
    }

    public func writeDLHeader(tag: Int64, bodyLength: Int64) {
    if (!_tagged)        {
            writeHdr(tag, bodyLength) {
    }
    else if (_isExplicit)        {
            /*
             * X.690-0207 8.14.2. If implicit tagging [..] was not used [..], the encoding shall be constructed
             * and the contents octets shall be the complete base encoding.
             */
            if (_tagNo > 30)
            {
                throw new IOException("explicit tag numbers > 30 not supported by DL generators");
            }
            writeHdr(BERTags.CONTEXT_SPECIFIC | BERTags.CONSTRUCTED, _tagNo, getDLEncodingLength(bodyLength));
            writeHdr(tag, bodyLength);
        }
    else        {
            /*
             * X.690-0207 8.14.3. If implicit tagging was used [..], then: a) the encoding shall be constructed
             * if the base encoding is constructed, and shall be primitive otherwise; and b) the contents octets
             * shall be [..] the contents octets of the base encoding.
             */
            writeHdr(inheritConstructedFlag(BERTags.CONTEXT_SPECIFIC, tag), _tagNo, bodyLength);
        }
    }

    public func write(b: Int64) {
    checkSpace(1)
    _target.write(b)
    _written++
    }

    public func flush() {
    _target.flush()
    }

    public func checkSpace(len: Int64) {
    if (_written + len > _limit)            {
                throw new IOException("attempt to write more than the declared " + _limit + " octets") {
    }
    }

}