// TlsRSAUtils.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsRSAUtils
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCertificateRole
use bouncycastle::tls::crypto::TlsEncryptor
use bouncycastle::tls::crypto::TlsSecret
use std::io

class TlsRSAUtils {

    static public func generateEncryptedPreMasterSecret(context: TlsContext, certificate: TlsCertificate, output: OutputStream): TlsSecret {
    let encryptor: TlsEncryptor = certificate.createEncryptor(TlsCertificateRole.RSA_ENCRYPTION)
    return TlsUtils.generateEncryptedPreMasterSecret(context, encryptor, output)
    }

}