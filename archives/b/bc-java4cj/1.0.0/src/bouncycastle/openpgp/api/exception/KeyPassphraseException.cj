// KeyPassphraseException.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.exception.KeyPassphraseException
// 模块: bouncycastle::openpgp::api::exception

use bouncycastle::openpgp::api::OpenPGPCertificate

class KeyPassphraseException {

    static public func componentKeyErrorMessage(key: OpenPGPCertificate.OpenPGPComponentKey, cause: Error): String {
    if (key.getKeyIdentifier().equals(key.getCertificate().getKeyIdentifier()))        {
            return "Cannot unlock primary key " + key.getKeyIdentifier() + ": " + cause.getMessage() {
    }
    else        {
            return "Cannot unlock subkey " + key.getKeyIdentifier() + " from key " +
                    key.getCertificate().getKeyIdentifier() + ": " + cause.getMessage();
        }
    }

    public func getCause(): Error {
    return cause
    }

}