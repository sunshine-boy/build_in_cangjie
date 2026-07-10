// ASN1OutputStream.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1OutputStream
// 模块: bouncycastle::asn1

use std::io

class ASN1OutputStream {

    static public func create(out: OutputStream): ASN1OutputStream {
    return ASN1OutputStream(out)
    }

    public func close() {
    os.close()
    }

    public func flush() {
    os.flush()
    }

    public func writeObject(encodable: ASN1Encodable) {
    if (null == encodable)        {
            throw new IOException("null object detected") {
    }
    writePrimitive(encodable.toASN1Primitive(), true)
    flushInternal()
    }

}