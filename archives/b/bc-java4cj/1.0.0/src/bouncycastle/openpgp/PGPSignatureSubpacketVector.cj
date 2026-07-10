// PGPSignatureSubpacketVector.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSignatureSubpacketVector
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::SignaturePacket
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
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
use bouncycastle::bcpg::sig::PrimaryUserID
use bouncycastle::bcpg::sig::RegularExpression
use bouncycastle::bcpg::sig::Revocable
use bouncycastle::bcpg::sig::RevocationKey
use bouncycastle::bcpg::sig::RevocationReason
use bouncycastle::bcpg::sig::SignatureCreationTime
use bouncycastle::bcpg::sig::SignatureExpirationTime
use bouncycastle::bcpg::sig::SignatureTarget
use bouncycastle::bcpg::sig::SignerUserID
use bouncycastle::bcpg::sig::TrustSignature
use std::collection
use std::io

class PGPSignatureSubpacketVector {

    static public func fromSubpackets(packets: Collection<SignatureSubpacket>): PGPSignatureSubpacketVector {
    if (packets == null)        {
            return fromSubpackets((SignatureSubpacket[]) null) {
    }
    else        {
            return fromSubpackets((SignatureSubpacket[])packets.toArray(new SignatureSubpacket[0]));
        }
    }

    public func getSubpacket(type: Int64): SignatureSubpacket {
    var i = 0
    while (i != packets.size) {
        if (packets[i].getType() == type) {
            return packets[i]
        }
        i++
    }
    return null
    }

    public func hasSubpacket(type: Int64): Bool {
    return getSubpacket(type) != null
    }

    public func getSubpackets(type: Int64): Array<SignatureSubpacket> {
    let list: Array = Array()
    var i = 0
    while (i != packets.size) {
        if (packets[i].getType() == type)            {
                list.add(packets[i]) {
        }
        i++
    }
    return (list.toArray(new SignatureSubpacket[]{} as Array<SignatureSubpacket>)
    )
    }

    public func getEmbeddedSignatures(): PGPSignatureList {
    let sigs: Array<SignatureSubpacket> = getSubpackets(SignatureSubpacketTags.EMBEDDED_SIGNATURE)
    let l: Array = Array()
    for (i in 0..sigs.size) {
        try            {
                l.append(new PGPSignature(SignaturePacket.fromByteArray(sigs[i].getData())));
            }
        catch (IOException e)            {
                throw new PGPException("Unable to parse signature packet: " + e.getMessage(), e);
            }
    }
    return new PGPSignatureList((PGPSignature[])l.toArray(new PGPSignature[l.size]))
    }

    public func getNotationDataOccurrences(): Array<NotationData> {
    let notations: Array<SignatureSubpacket> = getSubpackets(SignatureSubpacketTags.NOTATION_DATA)
    let vals: Array<NotationData> = Array<NotationData>(notations.size)
    for (i in 0..notations.size) {
        vals[i] = (NotationData)notations[i]
    }
    return vals
    }

    public func getNotationDataOccurences(): Array<NotationData> {
    return getNotationDataOccurrences()
    }

    public func getIssuerKeyID(): Int64 {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.ISSUER_KEY_ID)
    if (p == null) {
        return 0
    }
    return ((IssuerKeyID)p).getKeyID()
    }

    public func getSignatureCreationTime(): Date {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.CREATION_TIME)
    if (p == null) {
        return null
    }
    return ((SignatureCreationTime)p).getTime()
    }

    public func getSignatureExpirationTime(): Int64 {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.EXPIRE_TIME)
    if (p == null) {
        return 0
    }
    return ((SignatureExpirationTime)p).getTime()
    }

    public func getKeyExpirationTime(): Int64 {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.KEY_EXPIRE_TIME)
    if (p == null) {
        return 0
    }
    return ((KeyExpirationTime)p).getTime()
    }

    public func getPreferredHashAlgorithms(): Array<Int64> {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.PREFERRED_HASH_ALGS)
    if (p == null) {
        return null
    }
    return ((PreferredAlgorithms)p).getPreferences()
    }

    public func getPreferredSymmetricAlgorithms(): Array<Int64> {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.PREFERRED_SYM_ALGS)
    if (p == null) {
        return null
    }
    return ((PreferredAlgorithms)p).getPreferences()
    }

    public func getPreferredCompressionAlgorithms(): Array<Int64> {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.PREFERRED_COMP_ALGS)
    if (p == null) {
        return null
    }
    return ((PreferredAlgorithms)p).getPreferences()
    }

    public func getPreferredAEADAlgorithms(): Array<Int64> {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS)
    if (p == null) {
        return null
    }
    return ((PreferredAlgorithms)p).getPreferences()
    }

    public func getPreferredAEADCiphersuites(): PreferredAEADCiphersuites {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS)
    if (p == null) {
        return null
    }
    return (p as PreferredAEADCiphersuites)
    }

    public func getPreferredLibrePgpEncryptionModes(): Array<Int64> {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS)
    if (p == null) {
        return null
    }
    return ((LibrePGPPreferredEncryptionModes) p).getPreferences()
    }

    public func getKeyFlags(): Int64 {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.KEY_FLAGS)
    if (p == null) {
        return 0
    }
    return ((KeyFlags)p).getFlags()
    }

    public func getSignerUserID(): String {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.SIGNER_USER_ID)
    if (p == null) {
        return null
    }
    return ((SignerUserID)p).getID()
    }

    public func isPrimaryUserID(): Bool {
    let primaryId: PrimaryUserID = (this.getSubpacket(SignatureSubpacketTags.PRIMARY_USER_ID) as PrimaryUserID)
    if (primaryId != null)        {
            return primaryId.isPrimaryUserID() {
    }
    return false
    }

    public func getCriticalTags(): Array<Int64> {
    let count: Int64 = 0
    var i = 0
    while (i != packets.size) {
        if (packets[i].isCritical()) {
            count++
        }
        i++
    }
    let list: Array<Int64> = Array<Int64>(count)
    count = 0
    var i = 0
    while (i != packets.size) {
        if (packets[i].isCritical())            {
                list[count++] = packets[i].getType() {
        }
        i++
    }
    return list
    }

    public func getSignatureTarget(): SignatureTarget {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.SIGNATURE_TARGET)
    if (p == null) {
        return null
    }
    return new SignatureTarget(p.isCritical(), p.isLongLength(), p.getData())
    }

    public func getFeatures(): Features {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.FEATURES)
    if (p == null) {
        return null
    }
    return new Features(p.isCritical(), p.isLongLength(), p.getData())
    }

    public func getIssuerFingerprint(): IssuerFingerprint {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.ISSUER_FINGERPRINT)
    if (p == null) {
        return null
    }
    return new IssuerFingerprint(p.isCritical(), p.isLongLength(), p.getData())
    }

    public func getIntendedRecipientFingerprint(): IntendedRecipientFingerprint {
    let p: SignatureSubpacket = this.getSubpacket(SignatureSubpacketTags.INTENDED_RECIPIENT_FINGERPRINT)
    if (p == null) {
        return null
    }
    return new IntendedRecipientFingerprint(p.isCritical(), p.isLongLength(), p.getData())
    }

    public func getIntendedRecipientFingerprints(): Array<IntendedRecipientFingerprint> {
    let subpackets: Array<SignatureSubpacket> = this.getSubpackets(SignatureSubpacketTags.INTENDED_RECIPIENT_FINGERPRINT)
    let recipients: Array<IntendedRecipientFingerprint> = Array<IntendedRecipientFingerprint>(subpackets.size)
    for (i in 0..recipients.size) {
        recipients[i] = new IntendedRecipientFingerprint(subpackets[i].isCritical(), subpackets[i].isLongLength(), subpackets[i].getData())
    }
    return recipients
    }

    public func getExportable(): Exportable {
    let p: SignatureSubpacket = getSubpacket(SignatureSubpacketTags.EXPORTABLE)
    if (p == null) {
        return null
    }
    return new Exportable(p.isCritical(), p.isLongLength(), p.getData())
    }

    public func isExportable(): Bool {
    let exportable: Exportable = getExportable()
    return exportable == null || exportable.isExportable()
    }

    public func getPolicyURI(): PolicyURI {
    let p: SignatureSubpacket = getSubpacket(SignatureSubpacketTags.POLICY_URL)
    if (p == null) {
        return null
    }
    return new PolicyURI(p.isCritical(), p.isLongLength(), p.getData())
    }

    public func getPolicyURIs(): Array<PolicyURI> {
    let subpackets: Array<SignatureSubpacket> = getSubpackets(SignatureSubpacketTags.POLICY_URL)
    let policyURIS: Array<PolicyURI> = Array<PolicyURI>(subpackets.size)
    for (i in 0..subpackets.size) {
        let p: SignatureSubpacket = subpackets[i]
        policyURIS[i] = new PolicyURI(p.isCritical(), p.isLongLength(), p.getData())
    }
    return policyURIS
    }

    public func getRegularExpression(): RegularExpression {
    let p: SignatureSubpacket = getSubpacket(SignatureSubpacketTags.REG_EXP)
    if (p == null) {
        return null
    }
    return new RegularExpression(p.isCritical(), p.isLongLength(), p.getData())
    }

    public func getRegularExpressions(): Array<RegularExpression> {
    let subpackets: Array<SignatureSubpacket> = getSubpackets(SignatureSubpacketTags.REG_EXP)
    let regexes: Array<RegularExpression> = Array<RegularExpression>(subpackets.size)
    for (i in 0..regexes.size) {
        let p: SignatureSubpacket = subpackets[i]
        regexes[i] = new RegularExpression(p.isCritical(), p.isLongLength(), p.getData())
    }
    return regexes
    }

    public func getRevocable(): Revocable {
    let p: SignatureSubpacket = getSubpacket(SignatureSubpacketTags.REVOCABLE)
    if (p == null) {
        return null
    }
    return new Revocable(p.isCritical(), p.isLongLength(), p.getData())
    }

    public func isRevocable(): Bool {
    let revocable: Revocable = getRevocable()
    return revocable == null || revocable.isRevocable()
    }

    public func getRevocationKeys(): Array<RevocationKey> {
    let subpackets: Array<SignatureSubpacket> = getSubpackets(SignatureSubpacketTags.REVOCATION_KEY)
    let revocationKeys: Array<RevocationKey> = Array<RevocationKey>(subpackets.size)
    for (i in 0..revocationKeys.size) {
        revocationKeys[i] = new RevocationKey(subpackets[i].isCritical(), subpackets[i].isLongLength(), subpackets[i].getData())
    }
    return revocationKeys
    }

    public func getRevocationReason(): RevocationReason {
    let p: SignatureSubpacket = getSubpacket(SignatureSubpacketTags.REVOCATION_REASON)
    if (p == null) {
        return null
    }
    return new RevocationReason(p.isCritical(), p.isLongLength(), p.getData())
    }

    public func getTrust(): TrustSignature {
    let p: SignatureSubpacket = getSubpacket(SignatureSubpacketTags.TRUST_SIG)
    if (p == null) {
        return null
    }
    return new TrustSignature(p.isCritical(), p.isLongLength(), p.getData())
    }

    public func size(): Int64 {
    return packets.size
    }

    public func toArray(): Array<SignatureSubpacket> {
    let rv: Array<SignatureSubpacket> = Array<SignatureSubpacket>(packets.size)
    Array::copyOf(packets,  rv.size)
    return rv
    }

}