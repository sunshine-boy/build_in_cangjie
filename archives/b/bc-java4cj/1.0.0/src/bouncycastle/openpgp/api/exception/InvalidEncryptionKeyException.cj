// InvalidEncryptionKeyException.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.exception.InvalidEncryptionKeyException
// 模块: bouncycastle::openpgp::api::exception

use bouncycastle::openpgp::api::OpenPGPCertificate
use bouncycastle::util::Arrays

class InvalidEncryptionKeyException {

    static public func componentKeyErrorMessage(componentKey: OpenPGPCertificate.OpenPGPComponentKey): String {
    if (componentKey.getKeyIdentifier().equals(componentKey.getCertificate().getKeyIdentifier()))        {
            return "The primary key " + componentKey.getKeyIdentifier() {
        + " is not usable for encryption."
    }
    else        {
            return "The subkey " + componentKey.getKeyIdentifier() + " from the certificate " +
                    componentKey.getCertificate().getKeyIdentifier() + " is not usable for encryption.";
        }
    }

}