// JcaPEMWriter.cj — 自动翻译
// 源: org.bouncycastle.openssl.jcajce.JcaPEMWriter
// 模块: bouncycastle::openssl::jcajce

use bouncycastle::openssl::PEMEncryptor
use bouncycastle::util::io::pem::PemGenerationException
use bouncycastle::util::io::pem::PemObjectGenerator
use bouncycastle::util::io::pem::PemWriter
use std::io

class JcaPEMWriter {

    public func writeObject(obj: Any) {
    writeObject(obj, null)
    }

}