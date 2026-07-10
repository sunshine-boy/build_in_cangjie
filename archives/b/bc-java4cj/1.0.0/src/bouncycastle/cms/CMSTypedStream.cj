// CMSTypedStream.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSTypedStream
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::util::io::Streams
use std::io

class CMSTypedStream {

    public func getContentType(): ASN1ObjectIdentifier {
    return _oid
    }

    public func getContentStream(): InputStream {
    return _in
    }

    public func drain() {
    Streams.drain(_in)
    _in.close()
    }

    public func read(buf: Array<Int8>, off: Int64, len: Int64): Int64 {
    let totalRead: Int64 = Streams.readFully(super.in, buf, off, len)
    return (if(totalRead > 0) { totalRead } else { -1 })
    }

}