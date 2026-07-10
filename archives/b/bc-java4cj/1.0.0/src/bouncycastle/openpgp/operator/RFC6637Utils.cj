// RFC6637Utils.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.RFC6637Utils
// 模块: bouncycastle::openpgp::operator

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::bcpg::ECDHPublicBCPGKey
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::X25519PublicBCPGKey
use bouncycastle::bcpg::X448PublicBCPGKey
use bouncycastle::openpgp::PGPException
use bouncycastle::util::encoders::Hex
use std::io

class RFC6637Utils {

    static public func getXDHAlgorithm(pubKeyData: PublicKeyPacket): String {
    if ((pubKeyData.getKey() is X25519PublicBCPGKey)) {
        return "X25519withSHA256CKDF"
    }
    else if (pubKeyData.getKey() instanceof X448PublicBCPGKey)        {
            return "X448withSHA512CKDF";
        }
    let ecKey: ECDHPublicBCPGKey = (pubKeyData.getKey() as ECDHPublicBCPGKey)
    let curve: String = (if(ecKey.getCurveOID().equals(EdECObjectIdentifiers.id_X448)) { "X448" } else { "X25519" })
    match (ecKey.getHashAlgorithm())        {
        case HashAlgorithmTags.SHA256:
            return curve + "withSHA256CKDF";
        case HashAlgorithmTags.SHA384:
            return curve + "withSHA384CKDF";
        case HashAlgorithmTags.SHA512:
            return curve + "withSHA512CKDF";
        default:
            throw new IllegalArgumentException("Unknown hash algorithm specified: " + ecKey.getHashAlgorithm()) {
    }
    }

    static public func getAgreementAlgorithm(pubKeyData: PublicKeyPacket): String {
    let ecKey: ECDHPublicBCPGKey = (pubKeyData.getKey() as ECDHPublicBCPGKey)
    match (ecKey.getHashAlgorithm())        {
        case HashAlgorithmTags.SHA256:
            return "ECCDHwithSHA256CKDF";
        case HashAlgorithmTags.SHA384:
            return "ECCDHwithSHA384CKDF";
        case HashAlgorithmTags.SHA512:
            return "ECCDHwithSHA512CKDF";
        default:
            throw new IllegalArgumentException("Unknown hash algorithm specified: " + ecKey.getHashAlgorithm()) {
    }
    }

    static public func getKeyEncryptionOID(algID: Int64): ASN1ObjectIdentifier {
    match (algID)        {
        case SymmetricKeyAlgorithmTags.AES_128:
            return NISTObjectIdentifiers.id_aes128_wrap;
        case SymmetricKeyAlgorithmTags.AES_192:
            return NISTObjectIdentifiers.id_aes192_wrap;
        case SymmetricKeyAlgorithmTags.AES_256:
            return NISTObjectIdentifiers.id_aes256_wrap;
        //RFC3657
        case SymmetricKeyAlgorithmTags.CAMELLIA_128:
            return NTTObjectIdentifiers.id_camellia128_wrap;
        case SymmetricKeyAlgorithmTags.CAMELLIA_192:
            return NTTObjectIdentifiers.id_camellia192_wrap;
        case SymmetricKeyAlgorithmTags.CAMELLIA_256:
            return NTTObjectIdentifiers.id_camellia256_wrap;
        default:
            throw new PGPException("unknown symmetric algorithm ID: " + algID) {
    }
    }

    static public func createUserKeyingMaterial(pubKeyData: PublicKeyPacket, fingerPrintCalculator: KeyFingerPrintCalculator): Array<Int8> {
    let pOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let ecKey: ECDHPublicBCPGKey = (pubKeyData.getKey() as ECDHPublicBCPGKey)
    let encOid: Array<Int8> = ecKey.getCurveOID().getEncoded()
    pOut.write(encOid, 1, encOid.size - 1)
    pOut.write(pubKeyData.getAlgorithm())
    pOut.write(0x03)
    pOut.write(0x01)
    pOut.write(ecKey.getHashAlgorithm())
    pOut.write(ecKey.getSymmetricKeyAlgorithm())
    pOut.write(ANONYMOUS_SENDER)
    let fp: Array<Int8> = fingerPrintCalculator.calculateFingerprint(pubKeyData)
    if (pubKeyData.getVersion() == PublicKeyPacket.LIBREPGP_5)        {
            pOut.write(fp, 0, 20) {
    }
    else        {
            pOut.write(fp);
        }
    return pOut.toByteArray()
    }

}