// OpenPGPApi.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPApi
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::openpgp::PGPException
use std::collection

class OpenPGPApi {

    public func readKeyOrCertificate(): OpenPGPKeyReader {
    return OpenPGPKeyReader(implementation, policy)
    }

    public func generateKey(): OpenPGPKeyGenerator {
    return generateKey(PublicKeyPacket.VERSION_6)
    }

    public func signAndOrEncryptMessage(): OpenPGPMessageGenerator {
    return OpenPGPMessageGenerator(implementation, policy)
    }

    public func createDetachedSignature(): OpenPGPDetachedSignatureGenerator {
    return OpenPGPDetachedSignatureGenerator(implementation, policy)
    }

    public func decryptAndOrVerifyMessage(): OpenPGPMessageProcessor {
    return OpenPGPMessageProcessor(implementation, policy)
    }

    public func verifyDetachedSignature(): OpenPGPDetachedSignatureProcessor {
    return OpenPGPDetachedSignatureProcessor(implementation, policy)
    }

    public func editKey(key: OpenPGPKey): OpenPGPKeyEditor {
    return editKey(key, (char[]) null)
    }

    public func getKeyPassword(key: OpenPGPKey.OpenPGPSecretKey): Array<Rune> {
    return primaryKeyPassphrase
    }

    public func getImplementation(): OpenPGPImplementation {
    return implementation
    }

}