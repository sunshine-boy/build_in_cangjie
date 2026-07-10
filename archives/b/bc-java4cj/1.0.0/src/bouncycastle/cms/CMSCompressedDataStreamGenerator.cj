// CMSCompressedDataStreamGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSCompressedDataStreamGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::BERSequenceGenerator
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::operator::OutputCompressor
use std::io

class for {

    public func setBufferSize(bufferSize: Int64) {
    _bufferSize = bufferSize
    }

    public func open(out: OutputStream, compressor: OutputCompressor): OutputStream {
    return open(CMSObjectIdentifiers.data, out, compressor)
    }

    public func write(b: Int64) {
    _out.write(b)
    }

    public func close() {
    _out.close()
    _eiGen.close()
    _cGen.close()
    _sGen.close()
    }

}