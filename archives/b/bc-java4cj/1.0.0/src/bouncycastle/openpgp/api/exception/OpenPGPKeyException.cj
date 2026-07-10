// OpenPGPKeyException.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.exception.OpenPGPKeyException
// 模块: bouncycastle::openpgp::api::exception

use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::api::OpenPGPCertificate

class OpenPGPKeyException {

    public func getKey(): OpenPGPCertificate {
    return key
    }

}