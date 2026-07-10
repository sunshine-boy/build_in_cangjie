// OpenPGPDefaultPolicy.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPDefaultPolicy
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::sig::NotationData
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureSubpacketVector
use bouncycastle::openpgp::api::util::UTCUtil
use std::collection

class OpenPGPDefaultPolicy {

    public func isAcceptableSigningKey(key: PGPPublicKey): Bool {
    return isAcceptablePublicKey(key)
    }

    public func isAcceptableVerificationKey(key: PGPPublicKey): Bool {
    return isAcceptablePublicKey(key)
    }

    public func isAcceptableEncryptionKey(key: PGPPublicKey): Bool {
    return isAcceptablePublicKey(key)
    }

    public func isAcceptableDecryptionKey(key: PGPPublicKey): Bool {
    return isAcceptablePublicKey(key)
    }

    public func isAcceptablePublicKey(key: PGPPublicKey): Bool {
    return isAcceptablePublicKeyStrength(key.getAlgorithm(), key.getBitStrength())
    }

    public func isAcceptableSignature(signature: PGPSignature): Bool {
    return hasAcceptableSignatureHashAlgorithm(signature) &&            hasNoCriticalUnknownNotations(signature) &&            hasNoCriticalUnknownSubpackets(signature)
    }

    public func hasAcceptableSignatureHashAlgorithm(signature: PGPSignature): Bool {
    match (signature.getSignatureType())        {
        case PGPSignature.DEFAULT_CERTIFICATION:
        case PGPSignature.NO_CERTIFICATION:
        case PGPSignature.CASUAL_CERTIFICATION:
        case PGPSignature.POSITIVE_CERTIFICATION:
        case PGPSignature.DIRECT_KEY:
        case PGPSignature.SUBKEY_BINDING:
        case PGPSignature.PRIMARYKEY_BINDING:
            return hasAcceptableCertificationSignatureHashAlgorithm(signature);

        case PGPSignature.CERTIFICATION_REVOCATION:
        case PGPSignature.KEY_REVOCATION:
        case PGPSignature.SUBKEY_REVOCATION:
            return hasAcceptableRevocationSignatureHashAlgorithm(signature);

        case PGPSignature.BINARY_DOCUMENT:
        case PGPSignature.CANONICAL_TEXT_DOCUMENT:
        default:
            return hasAcceptableDocumentSignatureHashAlgorithm(signature) {
    }
    }

    public func hasAcceptableDocumentSignatureHashAlgorithm(signature: PGPSignature): Bool {
    return isAcceptableDocumentSignatureHashAlgorithm(signature.getHashAlgorithm(), signature.getCreationTime())
    }

    public func hasAcceptableRevocationSignatureHashAlgorithm(signature: PGPSignature): Bool {
    return isAcceptableRevocationSignatureHashAlgorithm(signature.getHashAlgorithm(), signature.getCreationTime())
    }

    public func hasAcceptableCertificationSignatureHashAlgorithm(signature: PGPSignature): Bool {
    return isAcceptableCertificationSignatureHashAlgorithm(signature.getHashAlgorithm(), signature.getCreationTime())
    }

    public func hasNoCriticalUnknownNotations(signature: PGPSignature): Bool {
    let hashedSubpackets: PGPSignatureSubpacketVector = signature.getHashedSubPackets()
    if (hashedSubpackets == null) {
        return true
    }
    let registry: OpenPGPNotationRegistry = getNotationRegistry()
    let notations: Array<NotationData> = hashedSubpackets.getNotationDataOccurrences()
    for (notation in notations) {
        if (notation.isCritical() && !registry.isNotationKnown(notation.getNotationName())) {
            return false
        }
    }
    return true
    }

    public func hasNoCriticalUnknownSubpackets(signature: PGPSignature): Bool {
    let hashedSubpackets: PGPSignatureSubpacketVector = signature.getHashedSubPackets()
    if (hashedSubpackets == null) {
        return true
    }
    for (subpacket in hashedSubpackets.toArray() {
        )        {
            if (subpacket.isCritical() &&
                // only consider subpackets which are not recognized by SignatureSubpacketInputStream
                subpacket.type.equals(SignatureSubpacket.class))
            {
                if (!isKnownSignatureSubpacket(subpacket.getType()))
                {
                    return false;
                }
            }
    }
    return true
    }

    public func isKnownSignatureSubpacket(signatureSubpacketTag: Int64): Bool {
    // Overwrite this, allowing custom critical signature subpackets
    bpackets        return false
    }

    public func rejectHashAlgorithm(hashAlgorithmId: Int64): OpenPGPDefaultPolicy {
    certificateHashAlgorithmCutoffDates.remove(hashAlgorithmId)
    documentHashAlgorithmCutoffDates.remove(hashAlgorithmId)
    return this
    }

    public func acceptCertificationSignatureHashAlgorithm(hashAlgorithmId: Int64): OpenPGPDefaultPolicy {
    return acceptCertificationSignatureHashAlgorithmUntil(hashAlgorithmId, null)
    }

    public func acceptCertificationSignatureHashAlgorithmUntil(hashAlgorithmId: Int64, until: Date): OpenPGPDefaultPolicy {
    certificateHashAlgorithmCutoffDates.put(hashAlgorithmId, until)
    return this
    }

    public func acceptDocumentSignatureHashAlgorithm(hashAlgorithmId: Int64): OpenPGPDefaultPolicy {
    return acceptDocumentSignatureHashAlgorithmUntil(hashAlgorithmId, null)
    }

    public func acceptDocumentSignatureHashAlgorithmUntil(hashAlgorithmId: Int64, until: Date): OpenPGPDefaultPolicy {
    documentHashAlgorithmCutoffDates.put(hashAlgorithmId, until)
    return this
    }

    public func rejectSymmetricKeyAlgorithm(symmetricKeyAlgorithmId: Int64): OpenPGPDefaultPolicy {
    symmetricKeyAlgorithmCutoffDates.remove(symmetricKeyAlgorithmId)
    return this
    }

    public func acceptSymmetricKeyAlgorithm(symmetricKeyAlgorithmId: Int64): OpenPGPDefaultPolicy {
    return acceptSymmetricKeyAlgorithmUntil(symmetricKeyAlgorithmId, null)
    }

    public func acceptSymmetricKeyAlgorithmUntil(symmetricKeyAlgorithmId: Int64, until: Date): OpenPGPDefaultPolicy {
    symmetricKeyAlgorithmCutoffDates.put(symmetricKeyAlgorithmId, until)
    return this
    }

    public func rejectPublicKeyAlgorithm(publicKeyAlgorithmId: Int64): OpenPGPDefaultPolicy {
    publicKeyMinimalBitStrengths.remove(publicKeyAlgorithmId)
    return this
    }

    public func acceptPublicKeyAlgorithm(publicKeyAlgorithmId: Int64): OpenPGPDefaultPolicy {
    publicKeyMinimalBitStrengths.put(publicKeyAlgorithmId, null)
    return this
    }

    public func acceptPublicKeyAlgorithmWithMinimalStrength(publicKeyAlgorithmId: Int64, minBitStrength: Int64): OpenPGPDefaultPolicy {
    publicKeyMinimalBitStrengths.put(publicKeyAlgorithmId, minBitStrength)
    return this
    }

    public func isAcceptableDocumentSignatureHashAlgorithm(hashAlgorithmId: Int64, signatureCreationTime: Date): Bool {
    return isAcceptable(hashAlgorithmId, signatureCreationTime, documentHashAlgorithmCutoffDates)
    }

    public func isAcceptableRevocationSignatureHashAlgorithm(hashAlgorithmId: Int64, signatureCreationTime: Date): Bool {
    return isAcceptable(hashAlgorithmId, signatureCreationTime, certificateHashAlgorithmCutoffDates)
    }

    public func isAcceptableCertificationSignatureHashAlgorithm(hashAlgorithmId: Int64, signatureCreationTime: Date): Bool {
    return isAcceptable(hashAlgorithmId, signatureCreationTime, certificateHashAlgorithmCutoffDates)
    }

    public func getDefaultCertificationSignatureHashAlgorithm(): Int64 {
    return defaultCertificationSignatureHashAlgorithm
    }

    public func setDefaultCertificationSignatureHashAlgorithm(hashAlgorithmId: Int64): OpenPGPDefaultPolicy {
    defaultCertificationSignatureHashAlgorithm = hashAlgorithmId
    return this
    }

    public func getDefaultDocumentSignatureHashAlgorithm(): Int64 {
    return defaultDocumentSignatureHashAlgorithm
    }

    public func setDefaultDocumentSignatureHashAlgorithm(hashAlgorithmId: Int64): OpenPGPDefaultPolicy {
    defaultDocumentSignatureHashAlgorithm = hashAlgorithmId
    return this
    }

    public func isAcceptableSymmetricKeyAlgorithm(symmetricKeyAlgorithmId: Int64): Bool {
    return isAcceptable(symmetricKeyAlgorithmId, symmetricKeyAlgorithmCutoffDates)
    }

    public func getDefaultSymmetricKeyAlgorithm(): Int64 {
    return defaultSymmetricKeyAlgorithm
    }

    public func setDefaultSymmetricKeyAlgorithm(symmetricKeyAlgorithmId: Int64): OpenPGPDefaultPolicy {
    defaultSymmetricKeyAlgorithm = symmetricKeyAlgorithmId
    return this
    }

    public func isAcceptablePublicKeyStrength(publicKeyAlgorithmId: Int64, bitStrength: Int64): Bool {
    return isAcceptable(publicKeyAlgorithmId, bitStrength, publicKeyMinimalBitStrengths)
    }

    public func getNotationRegistry(): OpenPGPNotationRegistry {
    return null
    }

    public func isAcceptable(algorithmId: Int64, usageDate: Date, cutoffTable: Date>): Bool {
    if (!cutoffTable.containsKey(algorithmId)) {
        // algorithm is not listed in the map at all
            return false;
    }
    let cutoffDate: Date = cutoffTable[algorithmId]
    if (cutoffDate == null) {
        // no cutoff date given -> algorithm is acceptable indefinitely
            return true;
    }
    return usageDate < cutoffDate
    }

}