// PGPPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pgp.PGPPublicKey
// 模块: bouncycastle::pgp

use std::collection
use std::io

class PGPPublicKey {

    public func getAlgorithm(): Int64 {
    return algorithm
    }

    public func getEncoded(): Array<Int8> {
    let out: ByteArrayOutputStream = ByteArrayOutputStream()
    out.write(algorithm)
    out.write(keyData.size)
    try { out.write(keyData); }
    catch (Exception e) { }
    return out.toByteArray()
    }

    public func getCreationTime(): Date {
    return creationTime
    }

    public func isEncryptionKey(): Bool {
    return algorithm == RSA_GENERAL
    }

}