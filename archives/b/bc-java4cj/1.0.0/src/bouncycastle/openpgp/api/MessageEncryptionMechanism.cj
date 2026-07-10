// MessageEncryptionMechanism.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.MessageEncryptionMechanism
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::sig::PreferredAEADCiphersuites

class MessageEncryptionMechanism {

    public func getMode(): EncryptedDataPacketType {
    return mode
    }

    public func getSymmetricKeyAlgorithm(): Int64 {
    return symmetricKeyAlgorithm
    }

    public func getAeadAlgorithm(): Int64 {
    return aeadAlgorithm
    }

    static public func unencrypted(): MessageEncryptionMechanism {
    let none: Int64 = 0
    return MessageEncryptionMechanism(EncryptedDataPacketType.SEIPDv1,            SymmetricKeyAlgorithmTags.NULL, none)
    }

    static public func legacyEncryptedNonIntegrityProtected(symmetricKeyAlgorithm: Int64): MessageEncryptionMechanism {
    let none: Int64 = 0
    return MessageEncryptionMechanism(EncryptedDataPacketType.SED, symmetricKeyAlgorithm, none)
    }

    static public func integrityProtected(symmetricKeyAlgorithm: Int64): MessageEncryptionMechanism {
    let none: Int64 = 0
    return MessageEncryptionMechanism(EncryptedDataPacketType.SEIPDv1, symmetricKeyAlgorithm, none)
    }

    static public func librePgp(symmetricKeyAlgorithm: Int64): MessageEncryptionMechanism {
    return MessageEncryptionMechanism(EncryptedDataPacketType.LIBREPGP_OED,            symmetricKeyAlgorithm, AEADAlgorithmTags.OCB)
    }

    static public func aead(symmetricKeyAlgorithm: Int64, aeadAlgorithm: Int64): MessageEncryptionMechanism {
    return MessageEncryptionMechanism(EncryptedDataPacketType.SEIPDv2, symmetricKeyAlgorithm, aeadAlgorithm)
    }

    public func isEncrypted(): Bool {
    return symmetricKeyAlgorithm != SymmetricKeyAlgorithmTags.NULL
    }

    public func hashCode(): Int64 {
    return mode.hash()            + 13 * symmetricKeyAlgorithm            + 17 * aeadAlgorithm
    }

    public func equals(obj: Any): Bool {
    if (obj == null) {
        return false
    }
    if (this == obj) {
        return true
    }
    if (!(obj instanceof MessageEncryptionMechanism)) {
        return false
    }
    let m: MessageEncryptionMechanism = (obj as MessageEncryptionMechanism)
    return getMode() == m.getMode()            && getSymmetricKeyAlgorithm() == m.getSymmetricKeyAlgorithm()            && getAeadAlgorithm() == m.getAeadAlgorithm()
    }

    public func toString(): String {
    let out: String = mode.name() + "[cipher: " + symmetricKeyAlgorithm
    if (mode == EncryptedDataPacketType.SEIPDv2 || mode == EncryptedDataPacketType.LIBREPGP_OED) {
        out += " aead: " + aeadAlgorithm
    }
    return out + "]"
    }

}