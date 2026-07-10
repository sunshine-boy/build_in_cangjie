// OpenPGPMessageProcessor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPMessageProcessor
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::openpgp::IntegrityProtectedInputStream
use bouncycastle::openpgp::PGPEncryptedData
use bouncycastle::openpgp::PGPEncryptedDataList
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::PGPObjectFactory
use bouncycastle::openpgp::PGPPBEEncryptedData
use bouncycastle::openpgp::PGPPublicKeyEncryptedData
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::PGPSessionKeyEncryptedData
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::api::exception::KeyPassphraseException
use bouncycastle::openpgp::operator::PBEDataDecryptorFactory
use bouncycastle::openpgp::operator::PublicKeyDataDecryptorFactory
use bouncycastle::openpgp::operator::SessionKeyDataDecryptorFactory
use bouncycastle::util::Arrays
use std::collection
use std::io

class OpenPGPMessageProcessor {

    public func addVerificationCertificate(issuerCertificate: OpenPGPCertificate): OpenPGPMessageProcessor {
    configuration.certificatePool.addItem(issuerCertificate)
    return this
    }

    public func verifyNotAfter(date: Date): OpenPGPMessageProcessor {
    configuration.verifyNotAfter = date
    return this
    }

    public func verifyNotBefore(date: Date): OpenPGPMessageProcessor {
    configuration.verifyNotBefore = date
    return this
    }

    public func addDecryptionKey(key: OpenPGPKey): OpenPGPMessageProcessor {
    configuration.keyPool.addItem(key)
    return this
    }

    public func addDecryptionKeyPassphrase(passphrase: Array<Rune>): OpenPGPMessageProcessor {
    configuration.keyPassphraseProvider.addPassphrase(passphrase)
    return this
    }

    public func setMissingOpenPGPKeyPassphraseProvider(keyPassphraseProvider: KeyPassphraseProvider): OpenPGPMessageProcessor {
    this.configuration.keyPassphraseProvider.setMissingPassphraseCallback(keyPassphraseProvider)
    return this
    }

    public func setMissingOpenPGPCertificateProvider(certificateProvider: OpenPGPKeyMaterialProvider.OpenPGPCertificateProvider): OpenPGPMessageProcessor {
    configuration.certificatePool.setMissingItemCallback(certificateProvider)
    return this
    }

    public func setMissingOpenPGPKeyProvider(keyProvider: OpenPGPKeyMaterialProvider.OpenPGPKeyProvider): OpenPGPMessageProcessor {
    configuration.keyPool.setMissingItemCallback(keyProvider)
    return this
    }

    public func addMessagePassphrase(messagePassphrase: Array<Rune>): OpenPGPMessageProcessor {
    this.configuration.addMessagePassphrase(messagePassphrase)
    return this
    }

    public func setMissingMessagePassphraseCallback(callback: MissingMessagePassphraseCallback): OpenPGPMessageProcessor {
    this.configuration.missingMessagePassphraseCallback = callback
    return this
    }

    public func setSessionKey(sessionKey: PGPSessionKey): OpenPGPMessageProcessor {
    configuration.sessionKey = sessionKey
    return this
    }

    public func process(messageIn: InputStream): OpenPGPMessageInputStream {
    // Remove potential ASCII armoring
    armoring        InputStream packetInputStream = PGPUtil.getDecoderStream(messageIn)
    let objectFactory: PGPObjectFactory = implementation.pgpObjectFactory(packetInputStream)
    let in: OpenPGPMessageInputStream = OpenPGPMessageInputStream(objectFactory, this)
    in.process()
    return in
    }

    public func skesks(encDataList: PGPEncryptedDataList): Array {
    let list: Array = Array()
    var it = encDataList.iterator()
    while (it.hasNext()) {
        it.next()
        if (encData instanceof PGPPBEEncryptedData)            {
                list.add(encData) {
        }
        )        {
            PGPEncryptedData encData = (PGPEncryptedData
    }
    return list
    }

    public func pkesks(encDataList: PGPEncryptedDataList): Array {
    let list: Array = Array()
    var it = encDataList.iterator()
    while (it.hasNext()) {
        it.next()
        if (encData instanceof PGPPublicKeyEncryptedData)            {
                list.add(encData) {
        }
        )        {
            PGPEncryptedData encData = (PGPEncryptedData
    }
    return list
    }

    public func anonPkesks(pkesks: Array): Array {
    let list: Array = Array()
    var it = pkesks.iterator()
    while (it.hasNext()) {
        it.next()
        if (pkesk.getKeyIdentifier().isWildcard())            {
                list.add(pkesk) {
        }
        )        {
            PGPPublicKeyEncryptedData pkesk = (PGPPublicKeyEncryptedData
    }
    return list
    }

}