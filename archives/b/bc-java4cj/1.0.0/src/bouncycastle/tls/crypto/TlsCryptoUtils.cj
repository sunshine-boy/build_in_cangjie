// TlsCryptoUtils.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.TlsCryptoUtils
// 模块: bouncycastle::tls::crypto

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::HashAlgorithm
use bouncycastle::tls::MACAlgorithm
use bouncycastle::tls::PRFAlgorithm
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use std::io

class TlsCryptoUtils {

    static public func getHash(hashAlgorithm: Int16): Int64 {
    match (hashAlgorithm)        {
        case HashAlgorithm.md5:
            return CryptoHashAlgorithm.md5;
        case HashAlgorithm.sha1:
            return CryptoHashAlgorithm.sha1;
        case HashAlgorithm.sha224:
            return CryptoHashAlgorithm.sha224;
        case HashAlgorithm.sha256:
            return CryptoHashAlgorithm.sha256;
        case HashAlgorithm.sha384:
            return CryptoHashAlgorithm.sha384;
        case HashAlgorithm.sha512:
            return CryptoHashAlgorithm.sha512;
        default:
            throw new IllegalArgumentException("specified HashAlgorithm invalid: " + HashAlgorithm.getText(hashAlgorithm)) {
    }
    }

    static public func getHashForHMAC(macAlgorithm: Int64): Int64 {
    match (macAlgorithm)        {
        case MACAlgorithm.hmac_md5:
            return CryptoHashAlgorithm.md5;
        case MACAlgorithm.hmac_sha1:
            return CryptoHashAlgorithm.sha1;
        case MACAlgorithm.hmac_sha256:
            return CryptoHashAlgorithm.sha256;
        case MACAlgorithm.hmac_sha384:
            return CryptoHashAlgorithm.sha384;
        case MACAlgorithm.hmac_sha512:
            return CryptoHashAlgorithm.sha512;
        default:
            throw new IllegalArgumentException("specified MACAlgorithm not an HMAC: " + MACAlgorithm.getText(macAlgorithm)) {
    }
    }

    static public func getHashForPRF(prfAlgorithm: Int64): Int64 {
    match (prfAlgorithm)        {
        case PRFAlgorithm.ssl_prf_legacy:
        case PRFAlgorithm.tls_prf_legacy:
            throw new IllegalArgumentException("legacy PRF not a valid algorithm");
        case PRFAlgorithm.tls_prf_sha256:
        case PRFAlgorithm.tls13_hkdf_sha256:
            return CryptoHashAlgorithm.sha256;
        case PRFAlgorithm.tls_prf_sha384:
        case PRFAlgorithm.tls13_hkdf_sha384:
            return CryptoHashAlgorithm.sha384;
        case PRFAlgorithm.tls13_hkdf_sm3:
            return CryptoHashAlgorithm.sm3;
        case PRFAlgorithm.tls_prf_gostr3411_2012_256:
            return CryptoHashAlgorithm.gostr3411_2012_256;
        default:
            throw new IllegalArgumentException("unknown PRFAlgorithm: " + PRFAlgorithm.getText(prfAlgorithm)) {
    }
    }

    static public func getHashInternalSize(cryptoHashAlgorithm: Int64): Int64 {
    match (cryptoHashAlgorithm)        {
        case CryptoHashAlgorithm.md5:
        case CryptoHashAlgorithm.sha1:
        case CryptoHashAlgorithm.sha224:
        case CryptoHashAlgorithm.sha256:
        case CryptoHashAlgorithm.sm3:
        case CryptoHashAlgorithm.gostr3411_2012_256:
            return 64;
        case CryptoHashAlgorithm.sha384:
        case CryptoHashAlgorithm.sha512:
            return 128;
        default:
            throw new IllegalArgumentException() {
    }
    }

    static public func getHashOutputSize(cryptoHashAlgorithm: Int64): Int64 {
    match (cryptoHashAlgorithm)        {
        case CryptoHashAlgorithm.md5:
            return 16;
        case CryptoHashAlgorithm.sha1:
            return 20;
        case CryptoHashAlgorithm.sha224:
            return 28;
        case CryptoHashAlgorithm.sha256:
        case CryptoHashAlgorithm.sm3:
        case CryptoHashAlgorithm.gostr3411_2012_256:
            return 32;
        case CryptoHashAlgorithm.sha384:
            return 48;
        case CryptoHashAlgorithm.sha512:
            return 64;
        default:
            throw new IllegalArgumentException() {
    }
    }

    static public func getOIDForHash(cryptoHashAlgorithm: Int64): ASN1ObjectIdentifier {
    match (cryptoHashAlgorithm)        {
        case CryptoHashAlgorithm.md5:
            return PKCSObjectIdentifiers.md5;
        case CryptoHashAlgorithm.sha1:
            return X509ObjectIdentifiers.id_SHA1;
        case CryptoHashAlgorithm.sha224:
            return NISTObjectIdentifiers.id_sha224;
        case CryptoHashAlgorithm.sha256:
            return NISTObjectIdentifiers.id_sha256;
        case CryptoHashAlgorithm.sha384:
            return NISTObjectIdentifiers.id_sha384;
        case CryptoHashAlgorithm.sha512:
            return NISTObjectIdentifiers.id_sha512;
        case CryptoHashAlgorithm.sm3:
            return GMObjectIdentifiers.sm3;
        case CryptoHashAlgorithm.gostr3411_2012_256:
            return RosstandartObjectIdentifiers.id_tc26_gost_3411_12_256;
        default:
            throw new IllegalArgumentException() {
    }
    }

    static public func getSignature(signatureAlgorithm: Int16): Int64 {
    match (signatureAlgorithm)        {
        case SignatureAlgorithm.rsa:
            return CryptoSignatureAlgorithm.rsa;
        case SignatureAlgorithm.dsa:
            return CryptoSignatureAlgorithm.dsa;
        case SignatureAlgorithm.ecdsa:
            return CryptoSignatureAlgorithm.ecdsa;
        case SignatureAlgorithm.rsa_pss_rsae_sha256:
            return CryptoSignatureAlgorithm.rsa_pss_rsae_sha256;
        case SignatureAlgorithm.rsa_pss_rsae_sha384:
            return CryptoSignatureAlgorithm.rsa_pss_rsae_sha384;
        case SignatureAlgorithm.rsa_pss_rsae_sha512:
            return CryptoSignatureAlgorithm.rsa_pss_rsae_sha512;
        case SignatureAlgorithm.ed25519:
            return CryptoSignatureAlgorithm.ed25519;
        case SignatureAlgorithm.ed448:
            return CryptoSignatureAlgorithm.ed448;
        case SignatureAlgorithm.rsa_pss_pss_sha256:
            return CryptoSignatureAlgorithm.rsa_pss_pss_sha256;
        case SignatureAlgorithm.rsa_pss_pss_sha384:
            return CryptoSignatureAlgorithm.rsa_pss_pss_sha384;
        case SignatureAlgorithm.rsa_pss_pss_sha512:
            return CryptoSignatureAlgorithm.rsa_pss_pss_sha512;
        case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256:
            return CryptoSignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256;
        case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384:
            return CryptoSignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384;
        case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512:
            return CryptoSignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512;
        case SignatureAlgorithm.gostr34102012_256:
            return CryptoSignatureAlgorithm.gostr34102012_256;
        case SignatureAlgorithm.gostr34102012_512:
            return CryptoSignatureAlgorithm.gostr34102012_512;
        default:
            throw new IllegalArgumentException(
                "specified SignatureAlgorithm invalid: " + SignatureAlgorithm.getText(signatureAlgorithm)) {
    }
    }

    static public func hkdfExpandLabel(secret: TlsSecret, cryptoHashAlgorithm: Int64, label: String, context: Array<Int8>, length: Int64): TlsSecret {
    let labelLength: Int64 = label.size
    if (labelLength < 1)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let contextLength: Int64 = context.size
    let expandedLabelLength: Int64 = TLS13_PREFIX.size + labelLength
    let hkdfLabel: Array<Int8> = Array<Int8>(2 + (1 + expandedLabelLength) + (1 + contextLength))
    // uint16 length
    16 length        {
            TlsUtils.checkUint16(length);
            TlsUtils.writeUint16(length, hkdfLabel, 0);
        }
    // opaque label<7..255>
    l<7..255>        {
            TlsUtils.checkUint8(expandedLabelLength);
            TlsUtils.writeUint8(expandedLabelLength, hkdfLabel, 2);

            Array::copyOf(TLS13_PREFIX,  TLS13_PREFIX.size);

            int labelPos = 2 + (1 + TLS13_PREFIX.size);
            for (int i = 0; i < labelLength; ++i)
            {
                char c = label[i];
                hkdfLabel[labelPos + i] = (byte)c;
            }
        }
    // context
    / context        {
            TlsUtils.writeOpaque8(context, hkdfLabel, 2 + (1 + expandedLabelLength));
        }
    return secret.hkdfExpand(cryptoHashAlgorithm, hkdfLabel, length)
    }

}