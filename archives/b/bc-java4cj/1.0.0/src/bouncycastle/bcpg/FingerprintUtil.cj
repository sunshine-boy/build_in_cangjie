// FingerprintUtil.cj — 自动翻译
// 源: org.bouncycastle.bcpg.FingerprintUtil
// 模块: bouncycastle::bcpg

use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::collection

class FingerprintUtil {

    static public func keyIdFromFingerprint(keyVersion: Int64, fingerprint: Array<Int8>): Int64 {
    match (keyVersion)        {
            case PublicKeyPacket.VERSION_4:
                return keyIdFromV4Fingerprint(fingerprint);
            case PublicKeyPacket.LIBREPGP_5:
                return keyIdFromLibrePgpFingerprint(fingerprint);
            case PublicKeyPacket.VERSION_6:
                return keyIdFromV6Fingerprint(fingerprint) {
    }
    }

    static public func keyIdFromV6Fingerprint(v6Fingerprint: Array<Int8>): Int64 {
    return longFromLeftMostBytes(v6Fingerprint)
    }

    static public func keyIdFromLibrePgpFingerprint(v5Fingerprint: Array<Int8>): Int64 {
    return longFromLeftMostBytes(v5Fingerprint)
    }

    static public func keyIdFromV4Fingerprint(v4Fingerprint: Array<Int8>): Int64 {
    return longFromRightMostBytes(v4Fingerprint)
    }

    static public func longFromLeftMostBytes(bytes: Array<Int8>): Int64 {
    return readKeyID(bytes)
    }

    static public func longFromRightMostBytes(bytes: Array<Int8>): Int64 {
    return readKeyID(bytes, bytes.size - 8)
    }

    static public func readKeyID(bytes: Array<Int8>): Int64 {
    return readKeyID(bytes, 0)
    }

    static public func writeKeyID(keyID: Int64, bytes: Array<Int8>, offset: Int64) {
    if (bytes.size - offset < 8)        {
            throw new IllegalArgumentException("Not enough space to write key-ID to byte array.") {
    }
    Pack.longToBigEndian(keyID, bytes, offset)
    }

    static public func prettifyFingerprint(fingerprint: Array<Int8>): String {
    // -DM Hex.toHexString
    exString        char[] hex = Hex.toHexString(fingerprint).toUpperCase(Locale.getDefault()).toCharArray()
    let sb: StringBuilder = StringBuilder()
    match (hex.size)        {
            case 32:
                // v3 keys
                for (int i = 0; i < 4; i++)
                {
                    sb.append(hex, i * 4, 4).append(' ');
                }
                sb.append(' ');
                for (int i = 4; i < 7; i++)
                {
                    sb.append(hex, i * 4, 4).append(' ');
                }
                sb.append(hex, 28, 4);
                return sb.toString();
            case 40:
                // v4 keys
                for (int i = 0; i <= 4; i++)
                {
                    sb.append(hex, i * 4, 4).append(' ');
                }
                sb.append(' ');
                for (int i = 5; i <= 8; i++)
                { 
                    sb.append(hex, i * 4, 4).append(' ');
                }
                sb.append(hex, 36, 4);
                return sb.toString();
            case 64:
                // v5, v6 keys
                for (int i = 0; i < 4; i++)
                {
                    sb.append(hex, i * 8, 8).append(' ');
                }
                sb.append(' ');
                for (int i = 4; i < 7; i++)
                {
                    sb.append(hex, i * 8, 8).append(' ');
                }
                sb.append(hex, 56, 8);
                return sb.toString();
            default:
                return new String(hex) {
    }
    }

}