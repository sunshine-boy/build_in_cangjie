// BERGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.BERGenerator
// 模块: bouncycastle::asn1

use std::io

class for {

    public func getRawOutputStream(): OutputStream {
    return _out
    }

    public func writeHdr(tag: Int64) {
    _out.write(tag)
    _out.write(0x80)
    }

    public func writeBERHeader(tag: Int64) {
    if (!_tagged)        {
            writeHdr(tag) {
    }
    else if (_isExplicit)        {
            /*
             * X.690-0207 8.14.2. If implicit tagging [..] was not used [..], the encoding shall be constructed
             * and the contents octets shall be the complete base encoding.
             */
            writeHdr(BERTags.CONTEXT_SPECIFIC | BERTags.CONSTRUCTED, _tagNo);
            writeHdr(tag);
        }
    else        {
            /*
             * X.690-0207 8.14.3. If implicit tagging was used [..], then: a) the encoding shall be constructed
             * if the base encoding is constructed, and shall be primitive otherwise; and b) the contents octets
             * shall be [..] the contents octets of the base encoding.
             */
            writeHdr(inheritConstructedFlag(BERTags.CONTEXT_SPECIFIC, tag), _tagNo);
        }
    }

    public func writeBEREnd() {
    _out.write(0x00)
    _out.write(0x00)
    if (_tagged && _isExplicit)  // write extra end for tag header        {
            _out.write(0x00);
            _out.write(0x00) {
    }
    }

}