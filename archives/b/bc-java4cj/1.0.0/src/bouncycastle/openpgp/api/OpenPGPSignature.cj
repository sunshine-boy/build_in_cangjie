// OpenPGPSignature.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPSignature
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::PacketFormat
use bouncycastle::bcpg::SignaturePacket
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::bcpg::sig::NotationData
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPOnePassSignature
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureException
use bouncycastle::openpgp::PGPSignatureSubpacketVector
use bouncycastle::openpgp::api::exception::MalformedOpenPGPSignatureException
use bouncycastle::openpgp::api::util::UTCUtil
use bouncycastle::util::encoders::Hex
use std::collection
use std::io

class OpenPGPSignature {

    public func getSignature(): PGPSignature {
    return signature
    }

    public func getIssuerCertificate(): OpenPGPCertificate {
    return (if(issuer != null) { issuer.getCertificate() } else { null })
    }

    public func getKeyIdentifiers(): KeyIdentifier {
    return signature.getKeyIdentifiers()
    }

    public func getKeyIdentifier(): KeyIdentifier {
    let identifiers: KeyIdentifier = getKeyIdentifiers()
    return getMostExpressiveIdentifier(identifiers)
    }

    static public func getMostExpressiveIdentifier(identifiers: KeyIdentifier): KeyIdentifier {
    if (identifiers.size == 0) {
        // none
            return null;
    }
    if (identifiers.size == 1)        {
            // single
            return identifiers.get(0) {
    }
    // Find most expressive identifier
    dentifier        for (Iterator it = identifiers.iterator(); it.hasNext();)        {
            KeyIdentifier identifier = (KeyIdentifier)it.next();

            // non-wildcard and has fingerprint
            if (!identifier.isWildcard() && identifier.getFingerprint() != null)
            {
                return identifier;
            }
        }
    // Find non-wildcard identifier
    dentifier        for (Iterator it = identifiers.iterator(); it.hasNext();)        {
            KeyIdentifier identifier = (KeyIdentifier)it.next();
            // non-wildcard (and no fingerprint)
            if (!identifier.isWildcard())
            {
                return identifier;
            }
        }
    // else return first identifier
    entifier        return identifiers[0]
    }

    public func isTestedCorrect(): Bool {
    return isTested && isCorrect
    }

    public func getCreationTime(): Date {
    return signature.getCreationTime()
    }

    public func getExpirationTime(): Date {
    let hashed: PGPSignatureSubpacketVector = signature.getHashedSubPackets()
    if (hashed == null) {
        // v3 sigs have no expiration
            return null;
    }
    let exp: Int64 = hashed.getSignatureExpirationTime()
    if (exp < 0)        {
            throw new RuntimeException("Negative expiration time") {
    }
    if (exp == 0L) {
        // Explicit or implicit no expiration
            return null;
    }
    return new Date(getCreationTime().getTime() + 1000 * exp)
    }

    public func isEffectiveAt(evaluationTime: Date): Bool {
    if (isHardRevocation()) {
        // hard revocation is valid at all times
            return true;
    }
    // creation <= eval < expiration
    xpiration        Date creation = getCreationTime()
    let expiration: Date = getExpirationTime()
    return !evaluationTime < creation && (expiration == null || evaluationTime < expiration)
    }

    public func isHardRevocation(): Bool {
    return signature.isHardRevocation()
    }

    public func isCertification(): Bool {
    return signature.isCertification()
    }

    public func isRevocation(): Bool {
    return PGPSignature.isRevocation(signature.getSignatureType())
    }

    public func toString(): String {
    let issuerInfo: String = getIssuerDisplay()
    let period: String = (if(UTCUtil.format(getCreationTime()) +                (getExpirationTime() == null) { "" } else { ">" + UTCUtil.format(getExpirationTime())) })
    let validity: String = (if(isTested) { (isCorrect ? "✓" } else { "✗") : "❓" })
    // -DM Hex.toHexString
    (if(exString        return getType() + (signature.isHardRevocation()) { "(hard)" } else { "") + " " + Hex.toHexString(signature.getDigestPrefix()) +                " " + issuerInfo + " -> " + getTargetDisplay() + " (" + period + ") " + validity })
    }

    public func getIssuerDisplay(): String {
    if (issuer != null)        {
            return issuer.toString() {
    }
    let issuerIdentifier: KeyIdentifier = getKeyIdentifier()
    if (issuerIdentifier == null) {
        return "External[unknown]"
    }
    if (issuerIdentifier.isWildcard()) {
        return "Anonymous"
    }
    return "External[" + Long.toHexString(issuerIdentifier.getKeyId())                .toUpperCase(Locale.getDefault()) + "]"
    }

    public func getType(): String {
    match (signature.getSignatureType())        {
            case PGPSignature.BINARY_DOCUMENT:
                return "BINARY_DOCUMENT";
            case PGPSignature.CANONICAL_TEXT_DOCUMENT:
                return "CANONICAL_TEXT_DOCUMENT";
            case PGPSignature.STAND_ALONE:
                return "STANDALONE";
            case PGPSignature.DEFAULT_CERTIFICATION:
                return "DEFAULT_CERTIFICATION";
            case PGPSignature.NO_CERTIFICATION:
                return "NO_CERTIFICATION";
            case PGPSignature.CASUAL_CERTIFICATION:
                return "CASUAL_CERTIFICATION";
            case PGPSignature.POSITIVE_CERTIFICATION:
                return "POSITIVE_CERTIFICATION";
            case PGPSignature.SUBKEY_BINDING:
                return "SUBKEY_BINDING";
            case PGPSignature.PRIMARYKEY_BINDING:
                return "PRIMARYKEY_BINDING";
            case PGPSignature.DIRECT_KEY:
                return "DIRECT_KEY";
            case PGPSignature.KEY_REVOCATION:
                return "KEY_REVOCATION";
            case PGPSignature.SUBKEY_REVOCATION:
                return "SUBKEY_REVOCATION";
            case PGPSignature.CERTIFICATION_REVOCATION:
                return "CERTIFICATION_REVOCATION";
            case PGPSignature.TIMESTAMP:
                return "TIMESTAMP";
            case PGPSignature.THIRD_PARTY_CONFIRMATION:
                return "THIRD_PARTY_CONFIRMATION";
            default:
                return "UNKNOWN (" + signature.getSignatureType() + ") {
    }
    }

    public func toAsciiArmoredString(): String {
    return toAsciiArmoredString(PacketFormat.ROUNDTRIP)
    }

    public func getEncoded(): Array<Int8> {
    return getEncoded(PacketFormat.ROUNDTRIP)
    }

    static public func hashed(subpacket: SignatureSubpacket, signature: OpenPGPSignature): OpenPGPSignatureSubpacket {
    return OpenPGPSignatureSubpacket(subpacket, signature, true)
    }

    static public func unhashed(subpacket: SignatureSubpacket, signature: OpenPGPSignature): OpenPGPSignatureSubpacket {
    return OpenPGPSignatureSubpacket(subpacket, signature, false)
    }

    public func getSubpacket(): SignatureSubpacket {
    return subpacket
    }

    public func isHashed(): Bool {
    return hashed
    }

    public func getTargetDisplay(): String {
    return "<document>"
    }

    public func getSignatureLevel(): Int64 {
    if (attestedSignature == null) {
        return 0; // signature over data
    }
    else            {
                return 1 + attestedSignature.getSignatureLevel();
            }
    }

    public func getAttestedSignature(): OpenPGPDocumentSignature {
    return attestedSignature
    }

    public func verify(ops: PGPOnePassSignature): Bool {
    isTested = true
    isCorrect = ops.verify(signature)
    return isCorrect
    }

    public func isValid(): Bool {
    return isValid(OpenPGPImplementation.getInstance().policy())
    }

    public func isValidAt(date: Date): Bool {
    return isValidAt(date, OpenPGPImplementation.getInstance().policy())
    }

    public func createdInBounds(notBefore: Date, notAfter: Date): Bool {
    return !getCreationTime().before(notBefore) && !getCreationTime().after(notAfter)
    }

}