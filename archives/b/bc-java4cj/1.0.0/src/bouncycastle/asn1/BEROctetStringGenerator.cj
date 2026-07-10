// BEROctetStringGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.BEROctetStringGenerator
// 模块: bouncycastle::asn1

use std::io

class BEROctetStringGenerator {

    public func getOctetOutputStream(): OutputStream {
    return getOctetOutputStream(new byte[1000])
    // limit for CER encoding.
    }

    public func write(b: Int64) {
    _buf[_off++] = (byte)b
    if (_off == _buf.size)            {
                DEROctetString.encode(_asn1Out, true, _buf, 0, _buf.size) {
        ;
                _off = 0
    }
    }

    public func close() {
    if (_off != 0)            {
                DEROctetString.encode(_asn1Out, true, _buf, 0, _off) {
    }
    _asn1Out.flushInternal()
    writeBEREnd()
    }

}