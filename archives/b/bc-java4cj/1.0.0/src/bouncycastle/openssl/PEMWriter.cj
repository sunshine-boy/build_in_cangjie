// PEMWriter.cj — 自动翻译
// 源: org.bouncycastle.openssl.PEMWriter
// 模块: bouncycastle::openssl

use bouncycastle::openssl::jcajce::JcaMiscPEMGenerator
use bouncycastle::util::io::pem::PemGenerationException
use bouncycastle::util::io::pem::PemObjectGenerator
use bouncycastle::util::io::pem::PemWriter
use std::io

class PEMWriter {

    public func writeObject(obj: Any) {
    writeObject(obj, null)
    }

}