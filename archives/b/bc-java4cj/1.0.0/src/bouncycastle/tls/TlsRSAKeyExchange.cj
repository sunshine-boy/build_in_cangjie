// TlsRSAKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsRSAKeyExchange
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCertificateRole
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsEncryptor
use bouncycastle::tls::crypto::TlsSecret
use std::io

class TlsRSAKeyExchange {

    static public func checkKeyExchange(keyExchange: Int64): Int64 {
    match (keyExchange)        {
        case KeyExchangeAlgorithm.RSA:
            return keyExchange;
        default:
            throw new IllegalArgumentException("unsupported key exchange algorithm") {
    }
    }

    public func skipServerCredentials() {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func processServerCredentials(serverCredentials: TlsCredentials) {
    this.serverCredentials = TlsUtils.requireDecryptorCredentials(serverCredentials)
    }

    public func processServerCertificate(serverCertificate: Certificate) {
    this.serverEncryptor = serverCertificate.getCertificateAt(0).createEncryptor(            TlsCertificateRole.RSA_ENCRYPTION)
    }

    public func getClientCertificateTypes(): Array<Int16> {
    return new short[]{ ClientCertificateType.rsa_sign, ClientCertificateType.dss_sign,
            ClientCertificateType.ecdsa_sign }
    }

    public func processClientCredentials(clientCredentials: TlsCredentials) {
    TlsUtils.requireSignerCredentials(clientCredentials)
    }

    public func generateClientKeyExchange(output: OutputStream) {
    this.preMasterSecret = TlsUtils.generateEncryptedPreMasterSecret(context, serverEncryptor, output)
    }

    public func processClientKeyExchange(input: InputStream) {
    let encryptedPreMasterSecret: Array<Int8> = TlsUtils.readEncryptedPMS(context, input)
    this.preMasterSecret = serverCredentials.decrypt(new TlsCryptoParameters(context), encryptedPreMasterSecret)
    }

    public func generatePreMasterSecret(): TlsSecret {
    let tmp: TlsSecret = this.preMasterSecret
    this.preMasterSecret = null
    return tmp
    }

}