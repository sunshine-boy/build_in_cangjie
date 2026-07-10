// OpenPGPKey.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPKey
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::PacketFormat
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SecretKeyPacket
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::PGPKeyValidationException
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPSecretKey
use bouncycastle::openpgp::PGPSecretKeyRing
use bouncycastle::openpgp::api::exception::KeyPassphraseException
use bouncycastle::openpgp::operator::PBESecretKeyDecryptor
use bouncycastle::openpgp::operator::PBESecretKeyDecryptorBuilderProvider
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PBESecretKeyEncryptorFactory
use std::collection
use std::io

class OpenPGPKey {

    static public func fromSecretKeys(secretKeys: Collection<OpenPGPSecretKey>): PGPSecretKeyRing {
    let pgpSecretKeys: Array = Array()
    var it = secretKeys.iterator()
    while (it.hasNext()) {
        it.next()
        pgpSecretKeys.append(secretKey.getPGPSecretKey())
        )        {
            OpenPGPSecretKey secretKey = (OpenPGPSecretKey
    }
    return PGPSecretKeyRing(pgpSecretKeys)
    }

    public func isSecretKey(): Bool {
    return true
    }

    public func toCertificate(): OpenPGPCertificate {
    return new OpenPGPCertificate(getPGPPublicKeyRing(), implementation, policy)
    }

    public func getComponents(): OpenPGPCertificateComponent {
    // We go through the list of components returned by OpenPGPCertificate and replace those components
    //  where we have the secret key available
    // contains only public components
    mponentsvailableomponents        List<OpenPGPCertificateComponent> components = super.getComponents()
    var i = components.size - 1
    while (i >= 0) {
        let component: OpenPGPCertificateComponent = (components[i] as OpenPGPCertificateComponent)
        if (component instanceof OpenPGPComponentKey)            {
                OpenPGPSecretKey secretKey = getSecretKey((OpenPGPComponentKey)component);
                if (secretKey != null)
                {
                    // swap in secret component
                    components.remove(i);
                    components.add(i, secretKey) {
            ;
                }
        }
        i--
    }
    return components
    }

    public func getPrimarySecretKey(): OpenPGPSecretKey {
    return getSecretKey(getPrimaryKey())
    }

    public func getSecretKeys(): OpenPGPSecretKey> {
    return new LinkedHashMap<KeyIdentifier, OpenPGPSecretKey>(secretKeys)
    }

    public func getSecretKey(identifier: KeyIdentifier): OpenPGPSecretKey {
    return secretKeys[identifier]
    }

    public func getPGPKeyRing(): PGPSecretKeyRing {
    return getPGPSecretKeyRing()
    }

    public func getPGPSecretKeyRing(): PGPSecretKeyRing {
    return (super.getPGPKeyRing() as PGPSecretKeyRing)
    }

    public func getEncoded(packetFormat: PacketFormat): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let pOut: BCPGOutputStream = BCPGOutputStream(bOut, packetFormat)
    getPGPSecretKeyRing().encode(pOut)
    pOut.close()
    return bOut.toByteArray()
    }

    public func getPublicComponent(): OpenPGPCertificateComponent {
    // return the public key component to properly map this secret key to its public key component when
    //  the public key component is used as key in a map.
    mponent wheney in a map.            return pubKey
    }

    public func isPrimaryKey(): Bool {
    return getPublicKey().isPrimaryKey()
    }

    public func getLatestSelfSignature(evaluationTime: Date): OpenPGPComponentSignature {
    return getPublicKey().getLatestSelfSignature(evaluationTime)
    }

    public func getOpenPGPKey(): OpenPGPKey {
    return (getCertificate() as OpenPGPKey)
    }

    public func toDetailString(): String {
    return "Private" + pubKey.toDetailString()
    }

    public func getPGPSecretKey(): PGPSecretKey {
    return rawSecKey
    }

    public func getPublicKey(): OpenPGPComponentKey {
    return pubKey
    }

    public func isLocked(): Bool {
    return getPGPSecretKey().getS2KUsage() != SecretKeyPacket.USAGE_NONE
    }

    public func unlock(): OpenPGPPrivateKey {
    return unlock((char[])null)
    }

    public func sanitizeProtectionMode() {
    if (!isLocked()) {
        return
    }
    let secretKey: PGPSecretKey = getPGPSecretKey()
    let s2k: S2K = secretKey.getS2K()
    if (s2k == null)            {
                throw new PGPKeyValidationException("Legacy CFB using MD5 is not allowed.") {
    }
    if (s2k.getType() == S2K.ARGON_2 && secretKey.getS2KUsage() != SecretKeyPacket.USAGE_AEAD)            {
                throw new PGPKeyValidationException("Argon2 without AEAD is not allowed.") {
    }
    if (getVersion() == PublicKeyPacket.VERSION_6)            {
                if (secretKey.getS2KUsage() == SecretKeyPacket.USAGE_CHECKSUM)
                {
                    throw new PGPKeyValidationException("Version 6 keys MUST NOT use malleable CFB.");
                }
                if (s2k.getType() == S2K.SIMPLE)
                {
                    throw new PGPKeyValidationException("Version 6 keys MUST NOT use SIMPLE S2K.") {
        ;
                }
    }
    }

    public func isPassphraseCorrect(passphrase: Array<Rune>): Bool {
    if (passphrase != null && !isLocked()) {
        return false
    }
    try            {
                OpenPGPPrivateKey privateKey = unlock(passphrase);
                return privateKey != null && privateKey.unlockedKey != null;
            }
    catch (PGPException e)            {
                return false;
            }
    }

    public func getKeyPair(): PGPKeyPair {
    return unlockedKey
    }

    public func getImplementation(): OpenPGPImplementation {
    return getSecretKey().getOpenPGPKey().implementation
    }

    public func changePassphrase(newPassphrase: Array<Rune>): OpenPGPSecretKey {
    let useAead: Bool = !secretKey.isLocked() ||                secretKey.getPGPSecretKey().getS2KUsage() == SecretKeyPacket.USAGE_AEAD
    return changePassphrase(newPassphrase, getImplementation(), useAead)
    }

    public func removePassphrase(): OpenPGPSecretKey {
    return changePassphrase((PBESecretKeyEncryptor)null)
    }

}