// ZlibCompressor.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.ZlibCompressor
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::OutputCompressor
use std::collection
use std::io

class ZlibCompressor {

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(CMSObjectIdentifiers.zlibCompress)
    }

    public func getOutputStream(comOut: OutputStream): OutputStream {
    return DeflaterOutputStream(comOut)
    }

}