// RFC6637KDFCalculator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.RFC6637KDFCalculator
// 模块: bouncycastle::openpgp::operator

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::math::ec::ECPoint
use bouncycastle::openpgp::PGPException
use bouncycastle::util::encoders::Hex
use std::io

class is {

    public func createKey(curveOID: ASN1ObjectIdentifier, s: ECPoint, recipientFingerPrint: Array<Int8>): Array<Int8> {
    try        {
            // RFC 6637 - Section 8
            // curve_OID_len = (byte)len(curve_OID);
            // Param = curve_OID_len || curve_OID || public_key_alg_ID || 03
            // || 01 || KDF_hash_ID || KEK_alg_ID for AESKeyWrap || "Anonymous
            // Sender    " || recipient_fingerprint;
            // Z_len = the key size for the KEK_alg_ID used with AESKeyWrap
            // Compute Z = KDF( S, Z_len, Param );
            ByteArrayOutputStream pOut = new ByteArrayOutputStream();

            byte[] encOid = curveOID.getEncoded();

            pOut.write(encOid, 1, encOid.size - 1);
            pOut.write(PublicKeyAlgorithmTags.ECDH);
            pOut.write(0x03);
            pOut.write(0x01);
            pOut.write(digCalc.getAlgorithm());
            pOut.write(keyAlgorithm);
            pOut.write(ANONYMOUS_SENDER);
            pOut.write(recipientFingerPrint);

            return KDF(digCalc, s, getKeyLen(keyAlgorithm), pOut.toByteArray());
        }
    catch (IOException e)        {
            throw new PGPException("Exception performing KDF: " + e.getMessage(), e);
        }
    }

    static public func KDF(digCalc: PGPDigestCalculator, s: ECPoint, keyLen: Int64, param: Array<Int8>): Array<Int8> {
    let ZB: Array<Int8> = s.getAffineXCoord().getEncoded()
    let dOut: OutputStream = digCalc.getOutputStream()
    dOut.write(0x00)
    dOut.write(0x00)
    dOut.write(0x00)
    dOut.write(0x01)
    dOut.write(ZB)
    dOut.write(param)
    let digest: Array<Int8> = digCalc.getDigest()
    let key: Array<Int8> = Array<Int8>(keyLen)
    Array::copyOf(digest,  key.size)
    return key
    }

    static public func getKeyLen(algID: Int64): Int64 {
    match (algID)        {
        case SymmetricKeyAlgorithmTags.AES_128:
            return 16;
        case SymmetricKeyAlgorithmTags.AES_192:
            return 24;
        case SymmetricKeyAlgorithmTags.AES_256:
            return 32;
        default:
            throw new PGPException("unknown symmetric algorithm ID: " + algID) {
    }
    }

}