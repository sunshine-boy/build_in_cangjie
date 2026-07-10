// BcMlsKdf.cj — 自动翻译
// 源: org.bouncycastle.mls.crypto.bc.BcMlsKdf
// 模块: bouncycastle::mls::crypto::bc

use bouncycastle::crypto::Digest
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::crypto::MlsKdf
use std::io

class BcMlsKdf {

    public func getDigest(): Digest {
    return kdf.getDigest()
    }

    public func getHashLength(): Int64 {
    return kdf.getDigest().getDigestSize()
    }

    public func extract(salt: Array<Int8>, ikm: Array<Int8>): Array<Int8> {
    let out: Array<Int8> = kdf.extractPRK(salt, ikm)
    kdf.getDigest().reset()
    return out
    }

    public func expand(prk: Array<Int8>, info: Array<Int8>, length: Int64): Array<Int8> {
    let okm: Array<Int8> = Array<Int8>(length)
    kdf.init(HKDFParameters.skipExtractParameters(prk, info))
    kdf.generateBytes(okm, 0, okm.size)
    kdf.getDigest().reset()
    return okm
    }

    public func expandWithLabel(secret: Array<Int8>, label: String, context: Array<Int8>, length: Int64): Array<Int8> {
    let stream: MLSOutputStream = MLSOutputStream()
    stream.write((short)length)
    stream.writeOpaque(("MLS 1.0 " + label).getBytes(StandardCharsets.UTF_8))
    stream.writeOpaque(context)
    let kdfLabel: Array<Int8> = stream.toByteArray()
    return expand(secret, kdfLabel, length)
    }

}