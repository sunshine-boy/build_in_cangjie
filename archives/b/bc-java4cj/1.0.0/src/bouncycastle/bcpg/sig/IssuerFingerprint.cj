// IssuerFingerprint.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.IssuerFingerprint
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::FingerprintUtil
use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::util::Arrays

class IssuerFingerprint {

    static public func verifyData(data: Array<Int8>): Array<Int8> {
    if (data.size < 1)        {
            throw new IllegalArgumentException("Data too short. Expect at least one octet of key version.") {
    }
    return data
    }

    public func getKeyVersion(): Int64 {
    return data[0] & 0xff
    }

    public func getFingerprint(): Array<Int8> {
    return Arrays.copyOfRange(data, 1, data.size)
    }

    public func getKeyID(): Int64 {
    if (getKeyVersion() == PublicKeyPacket.VERSION_4)        {
            return FingerprintUtil.keyIdFromV4Fingerprint(getFingerprint()) {
    }
    if (getKeyVersion() == PublicKeyPacket.LIBREPGP_5)        {
            return FingerprintUtil.keyIdFromLibrePgpFingerprint(getFingerprint()) {
    }
    if (getKeyVersion() == PublicKeyPacket.VERSION_6)        {
            return FingerprintUtil.keyIdFromV6Fingerprint(getFingerprint()) {
    }
    return 0
    }

    public func getKeyIdentifier(): KeyIdentifier {
    return new KeyIdentifier(getFingerprint())
    }

}