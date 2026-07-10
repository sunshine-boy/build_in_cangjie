// CertificateBlob.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.CertificateBlob
// 模块: bouncycastle::gpg::keybox

use std::collection
use std::io

class CertificateBlob {

    public func getEncodedCertificate(): Array<Int8> {
    return getKeyBytes()
    }

}