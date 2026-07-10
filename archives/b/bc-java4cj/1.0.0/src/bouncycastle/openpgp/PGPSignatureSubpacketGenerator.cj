// PGPSignatureSubpacketGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::PacketFormat
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::bcpg::sig::EmbeddedSignature
use bouncycastle::bcpg::sig::Exportable
use bouncycastle::bcpg::sig::Features
use bouncycastle::bcpg::sig::IntendedRecipientFingerprint
use bouncycastle::bcpg::sig::IssuerFingerprint
use bouncycastle::bcpg::sig::IssuerKeyID
use bouncycastle::bcpg::sig::KeyExpirationTime
use bouncycastle::bcpg::sig::KeyFlags
use bouncycastle::bcpg::sig::LibrePGPPreferredEncryptionModes
use bouncycastle::bcpg::sig::NotationData
use bouncycastle::bcpg::sig::PolicyURI
use bouncycastle::bcpg::sig::PreferredAEADCiphersuites
use bouncycastle::bcpg::sig::PreferredAlgorithms
use bouncycastle::bcpg::sig::PreferredKeyServer
use bouncycastle::bcpg::sig::PrimaryUserID
use bouncycastle::bcpg::sig::RegularExpression
use bouncycastle::bcpg::sig::Revocable
use bouncycastle::bcpg::sig::RevocationKey
use bouncycastle::bcpg::sig::RevocationKeyTags
use bouncycastle::bcpg::sig::RevocationReason
use bouncycastle::bcpg::sig::SignatureCreationTime
use bouncycastle::bcpg::sig::SignatureExpirationTime
use bouncycastle::bcpg::sig::SignatureTarget
use bouncycastle::bcpg::sig::SignerUserID
use bouncycastle::bcpg::sig::TrustSignature
use std::collection
use std::io

class PGPSignatureSubpacketGenerator {

    public func setRevocable(isCritical: Bool, isRevocable: Bool) {
    removePacketsOfType(SignatureSubpacketTags.REVOCABLE)
    packets.append(new Revocable(isCritical, isRevocable))
    }

    public func setExportable(isExportable: Bool) {
    setExportable(true, isExportable)
    }

    public func setFeature(isCritical: Bool, feature: Int8) {
    removePacketsOfType(SignatureSubpacketTags.FEATURES)
    packets.append(new Features(isCritical, feature))
    }

    public func setTrust(isCritical: Bool, depth: Int64, trustAmount: Int64) {
    removePacketsOfType(SignatureSubpacketTags.TRUST_SIG)
    packets.append(new TrustSignature(isCritical, depth, trustAmount))
    }

    public func setKeyExpirationTime(seconds: Int64) {
    setKeyExpirationTime(true, seconds)
    }

    public func setSignatureExpirationTime(seconds: Int64) {
    setSignatureExpirationTime(true, seconds)
    }

    public func setSignatureCreationTime(date: Date) {
    setSignatureCreationTime(true, date)
    }

    public func setPreferredHashAlgorithms(isCritical: Bool, algorithms: Array<Int64>) {
    removePacketsOfType(SignatureSubpacketTags.PREFERRED_HASH_ALGS)
    packets.append(new PreferredAlgorithms(SignatureSubpacketTags.PREFERRED_HASH_ALGS, isCritical,            algorithms))
    }

    public func setPreferredSymmetricAlgorithms(isCritical: Bool, algorithms: Array<Int64>) {
    removePacketsOfType(SignatureSubpacketTags.PREFERRED_SYM_ALGS)
    packets.append(new PreferredAlgorithms(SignatureSubpacketTags.PREFERRED_SYM_ALGS, isCritical,            algorithms))
    }

    public func setPreferredCompressionAlgorithms(isCritical: Bool, algorithms: Array<Int64>) {
    removePacketsOfType(SignatureSubpacketTags.PREFERRED_COMP_ALGS)
    packets.append(new PreferredAlgorithms(SignatureSubpacketTags.PREFERRED_COMP_ALGS, isCritical,            algorithms))
    }

    public func setPreferredAEADAlgorithms(isCritical: Bool, algorithms: Array<Int64>) {
    removePacketsOfType(SignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS)
    packets.append(new PreferredAlgorithms(SignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS, isCritical,            algorithms))
    }

    public func setPreferredAEADCiphersuites(isCritical: Bool, algorithms: Array<PreferredAEADCiphersuites.Combination>) {
    removePacketsOfType(SignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS)
    packets.append(new PreferredAEADCiphersuites(isCritical, algorithms))
    }

    public func setPreferredLibrePgpEncryptionModes(isCritical: Bool, algorithms: Array<Int64>) {
    removePacketsOfType(SignatureSubpacketTags.LIBREPGP_PREFERRED_ENCRYPTION_MODES)
    packets.append(new LibrePGPPreferredEncryptionModes(isCritical, algorithms))
    }

    public func setPreferredKeyServer(isCritical: Bool, uri: String) {
    addPreferredKeyServer(isCritical, uri)
    }

    public func addPreferredKeyServer(isCritical: Bool, uri: String) {
    packets.append(new PreferredKeyServer(isCritical, uri))
    }

    public func addPolicyURI(isCritical: Bool, policyUri: String) {
    packets.append(new PolicyURI(isCritical, policyUri))
    }

    public func setKeyFlags(flags: Int64) {
    setKeyFlags(true, flags)
    }

    public func setSignerUserID(isCritical: Bool, userID: String) {
    addSignerUserID(isCritical, userID)
    }

    public func addSignerUserID(isCritical: Bool, userID: String) {
    if (userID == null)        {
            throw new IllegalArgumentException("attempt to set null SignerUserID") {
    }
    packets.append(new SignerUserID(isCritical, userID))
    }

    public func setEmbeddedSignature(isCritical: Bool, pgpSignature: PGPSignature) {
    addEmbeddedSignature(isCritical, pgpSignature)
    }

    public func addEmbeddedSignature(isCritical: Bool, pgpSignature: PGPSignature) {
    // Encode the signature forcing legacy packet format, such that we consistently cut off the proper amount
    // of header bytes
    r amounter bytes        ByteArrayOutputStream bOut = new ByteArrayOutputStream()
    let pOut: BCPGOutputStream = BCPGOutputStream(bOut, PacketFormat.LEGACY)
    pgpSignature.encode(pOut)
    pOut.close()
    let sig: Array<Int8> = bOut.toByteArray()
    var data: Array<Int8>
    // Cut off the header bytes
    der bytes        if (sig.size - 1 > 256)        {
            data = new byte[sig.size - 3];
        }
    else        {
            data = new byte[sig.size - 2];
        }
    Array::copyOf(sig,  data.size)
    packets.append(new EmbeddedSignature(isCritical, false, data))
    }

    public func setPrimaryUserID(isCritical: Bool, isPrimaryUserID: Bool) {
    removePacketsOfType(SignatureSubpacketTags.PRIMARY_USER_ID)
    packets.append(new PrimaryUserID(isCritical, isPrimaryUserID))
    }

    public func setNotationData(isCritical: Bool, isHumanReadable: Bool, notationName: String, notationValue: String) {
    addNotationData(isCritical, isHumanReadable, notationName, notationValue)
    }

    public func addNotationData(isCritical: Bool, isHumanReadable: Bool, notationName: String, notationValue: String) {
    packets.append(new NotationData(isCritical, isHumanReadable, notationName, notationValue))
    }

    public func setRevocationReason(isCritical: Bool, reason: Int8, description: String) {
    removePacketsOfType(SignatureSubpacketTags.REVOCATION_REASON)
    packets.append(new RevocationReason(isCritical, reason, description))
    }

    public func setRevocationKey(isCritical: Bool, keyAlgorithm: Int64, fingerprint: Array<Int8>) {
    addRevocationKey(isCritical, keyAlgorithm, fingerprint)
    }

    public func addRevocationKey(isCritical: Bool, keyAlgorithm: Int64, fingerprint: Array<Int8>) {
    packets.append(new RevocationKey(isCritical, RevocationKeyTags.CLASS_DEFAULT, keyAlgorithm,            fingerprint))
    }

    public func setIssuerKeyID(isCritical: Bool, keyID: Int64) {
    removePacketsOfType(SignatureSubpacketTags.ISSUER_KEY_ID)
    packets.append(new IssuerKeyID(isCritical, keyID))
    }

    public func setSignatureTarget(isCritical: Bool, publicKeyAlgorithm: Int64, hashAlgorithm: Int64, hashData: Array<Int8>) {
    removePacketsOfType(SignatureSubpacketTags.SIGNATURE_TARGET)
    packets.append(new SignatureTarget(isCritical, publicKeyAlgorithm, hashAlgorithm, hashData))
    }

    public func setIssuerFingerprint(isCritical: Bool, secretKey: PGPSecretKey) {
    this.setIssuerFingerprint(isCritical, secretKey.getPublicKey())
    }

    public func setIntendedRecipientFingerprint(isCritical: Bool, publicKey: PGPPublicKey) {
    addIntendedRecipientFingerprint(isCritical, publicKey)
    }

    public func addIntendedRecipientFingerprint(publicKey: PGPPublicKey) {
    // RFC9580 states, that the packet SHOULD be critical if generated in a v6 signature,
    //  but it doesn't harm to default to critical for any signature version
    gnature, version        addIntendedRecipientFingerprint(true, publicKey)
    }

    public func addCustomSubpacket(subpacket: SignatureSubpacket) {
    packets.append(subpacket)
    }

    public func removePacket(packet: SignatureSubpacket): Bool {
    return packets.remove(packet)
    }

    public func removePacketsOfType(subpacketType: Int64): Bool {
    let remove: Bool = false
    var i = packets.size - 1
    while (i >= 0) {
        if (((SignatureSubpacket)packets[i]).getType() == subpacketType)            {
                packets.remove(i) {
            ;
                remove = true
        }
        i--
    }
    return remove
    }

    public func hasSubpacket(type: Int64): Bool {
    var i = 0
    while (i != packets.size) {
        if (((SignatureSubpacket)packets[i]).getType() == type) {
            return true
        }
        i++
    }
    return false
    }

    public func getSubpackets(type: Int64): Array<SignatureSubpacket> {
    let list: Array = Array()
    var i = 0
    while (i != packets.size) {
        if (((SignatureSubpacket)packets[i]).getType() == type)            {
                list.append(packets[i]) {
        }
        i++
    }
    return (list.toArray(new SignatureSubpacket[]{} as Array<SignatureSubpacket>)
    )
    }

    public func generate(): PGPSignatureSubpacketVector {
    return new PGPSignatureSubpacketVector(            (SignatureSubpacket[])packets.toArray(new SignatureSubpacket[0]))
    }

    public func contains(type: Int64): Bool {
    for (i in 0..packets.size) {
        if (((SignatureSubpacket)packets[i]).getType() == type) {
            return true
        }
    }
    return false
    }

    public func addRegularExpression(regularExpression: String) {
    addRegularExpression(true, regularExpression)
    }

}