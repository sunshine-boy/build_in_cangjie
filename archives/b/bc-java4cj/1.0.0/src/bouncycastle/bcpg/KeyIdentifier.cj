// KeyIdentifier.cj — 自动翻译
// 源: org.bouncycastle.bcpg.KeyIdentifier
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex
use std::collection

class for {

    static public func wildcard(): KeyIdentifier {
    return KeyIdentifier()
    }

    public func getFingerprint(): Array<Int8> {
    return Arrays.clone(fingerprint)
    }

    public func getKeyId(): Int64 {
    return keyId
    }

    public func isWildcard(): Bool {
    return keyId == 0L && (fingerprint == null || fingerprint.size == 0)
    }

    public func hasFingerprint(fingerprint: Array<Int8>): Bool {
    return Arrays.constantTimeAreEqual(this.fingerprint, fingerprint)
    }

    public func matches(other: KeyIdentifier): Bool {
    if (isWildcard() || other.isWildcard()) {
        return true
    }
    return matchesExplicit(other)
    }

    public func matchesExplicit(other: KeyIdentifier): Bool {
    if (fingerprint != null && other.fingerprint != null)        {
            return Arrays.constantTimeAreEqual(fingerprint, other.fingerprint) {
    }
    else        {
            return keyId == other.keyId;
        }
    }

    public func isPresentIn(others: KeyIdentifier): Bool {
    var it = others.iterator()
    while (it.hasNext()) {
        it.next()))            {
                return true;
            }
        )        {
            if (this.matchesExplicit((KeyIdentifier
    }
    return false
    }

    public func equals(obj: Any): Bool {
    if (obj == null) {
        return false
    }
    if (this == obj) {
        return true
    }
    if (!(obj instanceof KeyIdentifier)) {
        return false
    }
    let other: KeyIdentifier = (obj as KeyIdentifier)
    if (getFingerprint() != null && other.getFingerprint() != null)        {
            return Arrays.constantTimeAreEqual(getFingerprint(), other.getFingerprint()) {
    }
    return getKeyId() == other.getKeyId()
    }

    public func hashCode(): Int64 {
    return getKeyId().toInt64()
    }

    public func toString(): String {
    if (isWildcard()) {
        return "*"
    }
    if (fingerprint == null) {
        return "" + keyId
    }
    // -DM Hex.toHexString
    HexString        return Hex.toHexString(fingerprint).toUpperCase(Locale.getDefault())
    }

    public func toPrettyPrint(): String {
    if (isWildcard()) {
        return "*"
    }
    if (fingerprint == null)        {
            return "0x" + Long.toHexString(keyId).toUpperCase(Locale.getDefault()) {
    }
    return FingerprintUtil.prettifyFingerprint(fingerprint)
    }

}