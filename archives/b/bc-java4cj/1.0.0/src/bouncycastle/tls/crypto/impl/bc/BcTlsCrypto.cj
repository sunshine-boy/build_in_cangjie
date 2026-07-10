// BcTlsCrypto.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::Digest
use bouncycastle::crypto::agreement::srp::SRP6Client
use bouncycastle::crypto::agreement::srp::SRP6Server
use bouncycastle::crypto::agreement::srp::SRP6VerifierGenerator
use bouncycastle::crypto::digests::GOST3411_2012_256Digest
use bouncycastle::crypto::digests::MD5Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SM3Digest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::ARIAEngine
use bouncycastle::crypto::engines::CamelliaEngine
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::engines::SEEDEngine
use bouncycastle::crypto::engines::SM4Engine
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::modes::AEADBlockCipher
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::CCMBlockCipher
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::crypto::params::SRP6GroupParameters
use bouncycastle::crypto::prng::DigestRandomGenerator
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::CertificateType
use bouncycastle::tls::EncryptionAlgorithm
use bouncycastle::tls::HashAlgorithm
use bouncycastle::tls::MACAlgorithm
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::CryptoSignatureAlgorithm
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCipher
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsCryptoUtils
use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::TlsDHDomain
use bouncycastle::tls::crypto::TlsECConfig
use bouncycastle::tls::crypto::TlsECDomain
use bouncycastle::tls::crypto::TlsHMAC
use bouncycastle::tls::crypto::TlsHash
use bouncycastle::tls::crypto::TlsKemConfig
use bouncycastle::tls::crypto::TlsKemDomain
use bouncycastle::tls::crypto::TlsNonceGenerator
use bouncycastle::tls::crypto::TlsSRP6Client
use bouncycastle::tls::crypto::TlsSRP6Server
use bouncycastle::tls::crypto::TlsSRP6VerifierGenerator
use bouncycastle::tls::crypto::TlsSRPConfig
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::tls::crypto::impl::AbstractTlsCrypto
use bouncycastle::tls::crypto::impl::Tls13NullCipher
use bouncycastle::tls::crypto::impl::TlsAEADCipher
use bouncycastle::tls::crypto::impl::TlsBlockCipher
use bouncycastle::tls::crypto::impl::TlsImplUtils
use bouncycastle::tls::crypto::impl::TlsNullCipher
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::math
use std::security

class provides {

    public func getSecureRandom(): SecureRandom {
    return entropySource
    }

    public func createCertificate(encoding: Array<Int8>): TlsCertificate {
    return createCertificate(CertificateType.X509, encoding)
    }

    public func createCipher(cryptoParams: TlsCryptoParameters, encryptionAlgorithm: Int64, macAlgorithm: Int64): TlsCipher {
    match (encryptionAlgorithm)        {
        case EncryptionAlgorithm.AES_128_CBC:
        case EncryptionAlgorithm.ARIA_128_CBC:
        case EncryptionAlgorithm.CAMELLIA_128_CBC:
        case EncryptionAlgorithm.SEED_CBC:
        case EncryptionAlgorithm.SM4_CBC:
            return createCipher_CBC(cryptoParams, encryptionAlgorithm, 16, macAlgorithm);

        case EncryptionAlgorithm._3DES_EDE_CBC:
            return createCipher_CBC(cryptoParams, encryptionAlgorithm, 24, macAlgorithm);

        case EncryptionAlgorithm.AES_256_CBC:
        case EncryptionAlgorithm.ARIA_256_CBC:
        case EncryptionAlgorithm.CAMELLIA_256_CBC:
            return createCipher_CBC(cryptoParams, encryptionAlgorithm, 32, macAlgorithm);

        case EncryptionAlgorithm.AES_128_CCM:
            // NOTE: Ignores macAlgorithm
            return createCipher_AES_CCM(cryptoParams, 16, 16);
        case EncryptionAlgorithm.AES_128_CCM_8:
            // NOTE: Ignores macAlgorithm
            return createCipher_AES_CCM(cryptoParams, 16, 8);
        case EncryptionAlgorithm.AES_128_GCM:
            // NOTE: Ignores macAlgorithm
            return createCipher_AES_GCM(cryptoParams, 16, 16);
        case EncryptionAlgorithm.AES_256_CCM:
            // NOTE: Ignores macAlgorithm
            return createCipher_AES_CCM(cryptoParams, 32, 16);
        case EncryptionAlgorithm.AES_256_CCM_8:
            // NOTE: Ignores macAlgorithm
            return createCipher_AES_CCM(cryptoParams, 32, 8);
        case EncryptionAlgorithm.AES_256_GCM:
            // NOTE: Ignores macAlgorithm
            return createCipher_AES_GCM(cryptoParams, 32, 16);
        case EncryptionAlgorithm.ARIA_128_GCM:
            // NOTE: Ignores macAlgorithm
            return createCipher_ARIA_GCM(cryptoParams, 16, 16);
        case EncryptionAlgorithm.ARIA_256_GCM:
            // NOTE: Ignores macAlgorithm
            return createCipher_ARIA_GCM(cryptoParams, 32, 16);
        case EncryptionAlgorithm.CAMELLIA_128_GCM:
            // NOTE: Ignores macAlgorithm
            return createCipher_Camellia_GCM(cryptoParams, 16, 16);
        case EncryptionAlgorithm.CAMELLIA_256_GCM:
            // NOTE: Ignores macAlgorithm
            return createCipher_Camellia_GCM(cryptoParams, 32, 16);
        case EncryptionAlgorithm.CHACHA20_POLY1305:
            // NOTE: Ignores macAlgorithm
            return createChaCha20Poly1305(cryptoParams);
        case EncryptionAlgorithm.NULL:
            return createNullCipher(cryptoParams, macAlgorithm);
        case EncryptionAlgorithm.NULL_HMAC_SHA256:
            // NOTE: Ignores macAlgorithm
            return create13NullCipher(cryptoParams, MACAlgorithm.hmac_sha256);
        case EncryptionAlgorithm.NULL_HMAC_SHA384:
            // NOTE: Ignores macAlgorithm
            return create13NullCipher(cryptoParams, MACAlgorithm.hmac_sha384);
        case EncryptionAlgorithm.SM4_CCM:
            // NOTE: Ignores macAlgorithm
            return createCipher_SM4_CCM(cryptoParams);
        case EncryptionAlgorithm.SM4_GCM:
            // NOTE: Ignores macAlgorithm
            return createCipher_SM4_GCM(cryptoParams);

        case EncryptionAlgorithm._28147_CNT_IMIT:
        case EncryptionAlgorithm.DES40_CBC:
        case EncryptionAlgorithm.DES_CBC:
        case EncryptionAlgorithm.IDEA_CBC:
        case EncryptionAlgorithm.KUZNYECHIK_CTR_OMAC:
        case EncryptionAlgorithm.MAGMA_CTR_OMAC:
        case EncryptionAlgorithm.RC2_CBC_40:
        case EncryptionAlgorithm.RC4_128:
        case EncryptionAlgorithm.RC4_40:
        default:
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    public func createDHDomain(dhConfig: TlsDHConfig): TlsDHDomain {
    return BcTlsDHDomain(this, dhConfig)
    }

    public func createECDomain(ecConfig: TlsECConfig): TlsECDomain {
    match (ecConfig.getNamedGroup())        {
        case NamedGroup.x25519:
            return new BcX25519Domain(this);
        case NamedGroup.x448:
            return new BcX448Domain(this);
        default:
            return new BcTlsECDomain(this, ecConfig) {
    }
    }

    public func createKemDomain(kemConfig: TlsKemConfig): TlsKemDomain {
    return BcTlsMLKemDomain(this, kemConfig)
    }

    public func createNonceGenerator(additionalSeedMaterial: Array<Int8>): TlsNonceGenerator {
    let cryptoHashAlgorithm: Int64 = CryptoHashAlgorithm.sha256
    let digest: Digest = createDigest(cryptoHashAlgorithm)
    let seed: Array<Int8> = Array<Int8>(TlsCryptoUtils.getHashOutputSize(cryptoHashAlgorithm))
    getSecureRandom().nextBytes(seed)
    let nonceGen: DigestRandomGenerator = DigestRandomGenerator(digest)
    nonceGen.addSeedMaterial(additionalSeedMaterial)
    nonceGen.addSeedMaterial(seed)
    return BcTlsNonceGenerator(nonceGen)
    }

    public func hasAnyStreamVerifiers(signatureAndHashAlgorithms: Vector): Bool {
    for (i in 0..count) {
        let algorithm: SignatureAndHashAlgorithm = (signatureAndHashAlgorithms.elementAt(i) as SignatureAndHashAlgorithm)
        match (SignatureScheme.from(algorithm)) {
            case SignatureScheme.ed25519 =>
            case SignatureScheme.ed448 =>
            return true
        }
    }
    return false
    }

    public func hasAnyStreamVerifiersLegacy(clientCertificateTypes: Array<Int16>): Bool {
    return false
    }

    public func hasCryptoHashAlgorithm(cryptoHashAlgorithm: Int64): Bool {
    match (cryptoHashAlgorithm) {
        case CryptoHashAlgorithm.md5 =>
        case CryptoHashAlgorithm.sha1 =>
        case CryptoHashAlgorithm.sha224 =>
        case CryptoHashAlgorithm.sha256 =>
        case CryptoHashAlgorithm.sha384 =>
        case CryptoHashAlgorithm.sha512 =>
        case CryptoHashAlgorithm.sm3 =>
        case CryptoHashAlgorithm.gostr3411_2012_256 =>
        return true
    }
    }

    public func hasCryptoSignatureAlgorithm(cryptoSignatureAlgorithm: Int64): Bool {
    match (cryptoSignatureAlgorithm) {
        case CryptoSignatureAlgorithm.rsa =>
        case CryptoSignatureAlgorithm.dsa =>
        case CryptoSignatureAlgorithm.ecdsa =>
        case CryptoSignatureAlgorithm.rsa_pss_rsae_sha256 =>
        case CryptoSignatureAlgorithm.rsa_pss_rsae_sha384 =>
        case CryptoSignatureAlgorithm.rsa_pss_rsae_sha512 =>
        case CryptoSignatureAlgorithm.ed25519 =>
        case CryptoSignatureAlgorithm.ed448 =>
        case CryptoSignatureAlgorithm.rsa_pss_pss_sha256 =>
        case CryptoSignatureAlgorithm.rsa_pss_pss_sha384 =>
        case CryptoSignatureAlgorithm.rsa_pss_pss_sha512 =>
        case CryptoSignatureAlgorithm.sm2 =>
        // RFC 8998
            return true;

        // TODO[RFC 9189]
        case CryptoSignatureAlgorithm.gostr34102012_256 =>
        case CryptoSignatureAlgorithm.gostr34102012_512 =>
    }
    }

    public func hasDHAgreement(): Bool {
    return true
    }

    public func hasECDHAgreement(): Bool {
    return true
    }

    public func hasEncryptionAlgorithm(encryptionAlgorithm: Int64): Bool {
    match (encryptionAlgorithm)        {
        case EncryptionAlgorithm._3DES_EDE_CBC:
        case EncryptionAlgorithm.AES_128_CBC:
        case EncryptionAlgorithm.AES_128_CCM:
        case EncryptionAlgorithm.AES_128_CCM_8:
        case EncryptionAlgorithm.AES_128_GCM:
        case EncryptionAlgorithm.AES_256_CBC:
        case EncryptionAlgorithm.AES_256_CCM:
        case EncryptionAlgorithm.AES_256_CCM_8:
        case EncryptionAlgorithm.AES_256_GCM:
        case EncryptionAlgorithm.ARIA_128_CBC:
        case EncryptionAlgorithm.ARIA_128_GCM:
        case EncryptionAlgorithm.ARIA_256_CBC:
        case EncryptionAlgorithm.ARIA_256_GCM:
        case EncryptionAlgorithm.CAMELLIA_128_CBC:
        case EncryptionAlgorithm.CAMELLIA_128_GCM:
        case EncryptionAlgorithm.CAMELLIA_256_CBC:
        case EncryptionAlgorithm.CAMELLIA_256_GCM:
        case EncryptionAlgorithm.CHACHA20_POLY1305:
        case EncryptionAlgorithm.NULL:
        case EncryptionAlgorithm.SEED_CBC:
        case EncryptionAlgorithm.SM4_CBC:
        case EncryptionAlgorithm.SM4_CCM:
        case EncryptionAlgorithm.SM4_GCM:
            return true;

        case EncryptionAlgorithm.NULL_HMAC_SHA256:
            return hasMacAlgorithm(MACAlgorithm.hmac_sha256);

        case EncryptionAlgorithm.NULL_HMAC_SHA384:
            return hasMacAlgorithm(MACAlgorithm.hmac_sha384) {
        case EncryptionAlgorithm._28147_CNT_IMIT =>
        case EncryptionAlgorithm.DES_CBC =>
        case EncryptionAlgorithm.DES40_CBC =>
        case EncryptionAlgorithm.IDEA_CBC =>
        case EncryptionAlgorithm.KUZNYECHIK_CTR_OMAC =>
        case EncryptionAlgorithm.MAGMA_CTR_OMAC =>
        case EncryptionAlgorithm.RC2_CBC_40 =>
        case EncryptionAlgorithm.RC4_128 =>
        case EncryptionAlgorithm.RC4_40 =>
    }
    }

    public func hasHKDFAlgorithm(cryptoHashAlgorithm: Int64): Bool {
    match (cryptoHashAlgorithm) {
        case CryptoHashAlgorithm.sha256 =>
        case CryptoHashAlgorithm.sha384 =>
        case CryptoHashAlgorithm.sha512 =>
        case CryptoHashAlgorithm.sm3 =>
        return true
    }
    }

    public func hasKemAgreement(): Bool {
    return true
    }

    public func hasMacAlgorithm(macAlgorithm: Int64): Bool {
    match (macAlgorithm) {
        case MACAlgorithm.hmac_md5 =>
        case MACAlgorithm.hmac_sha1 =>
        case MACAlgorithm.hmac_sha256 =>
        case MACAlgorithm.hmac_sha384 =>
        case MACAlgorithm.hmac_sha512 =>
        return true
    }
    }

    public func hasNamedGroup(namedGroup: Int64): Bool {
    return NamedGroup.refersToASpecificCurve(namedGroup)            || NamedGroup.refersToASpecificFiniteField(namedGroup)            || NamedGroup.refersToASpecificKem(namedGroup)
    }

    public func hasRSAEncryption(): Bool {
    return true
    }

    public func hasSignatureAlgorithm(signatureAlgorithm: Int16): Bool {
    match (signatureAlgorithm) {
        case SignatureAlgorithm.rsa =>
        case SignatureAlgorithm.dsa =>
        case SignatureAlgorithm.ecdsa =>
        case SignatureAlgorithm.ed25519 =>
        case SignatureAlgorithm.ed448 =>
        case SignatureAlgorithm.rsa_pss_rsae_sha256 =>
        case SignatureAlgorithm.rsa_pss_rsae_sha384 =>
        case SignatureAlgorithm.rsa_pss_rsae_sha512 =>
        case SignatureAlgorithm.rsa_pss_pss_sha256 =>
        case SignatureAlgorithm.rsa_pss_pss_sha384 =>
        case SignatureAlgorithm.rsa_pss_pss_sha512 =>
        case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256 =>
        case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384 =>
        case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512 =>
        return true;

        // TODO[RFC 9189]
        case SignatureAlgorithm.gostr34102012_256 =>
        case SignatureAlgorithm.gostr34102012_512 =>
    }
    }

    public func hasSignatureAndHashAlgorithm(sigAndHashAlgorithm: SignatureAndHashAlgorithm): Bool {
    let signatureScheme: Int64 = SignatureScheme.from(sigAndHashAlgorithm)
    if (SignatureScheme.isMLDSA(signatureScheme) ||            SignatureScheme.isSLHDSA(signatureScheme))        {
            return hasSignatureScheme(signatureScheme) {
    }
    let signature: Int16 = sigAndHashAlgorithm.getSignature()
    match (sigAndHashAlgorithm.getHash())        {
        case HashAlgorithm.md5:
            return SignatureAlgorithm.rsa == signature && hasSignatureAlgorithm(signature);
        default:
            return hasSignatureAlgorithm(signature) {
    }
    }

    public func hasSignatureScheme(signatureScheme: Int64): Bool {
    match (signatureScheme)        {
        case SignatureScheme.mldsa44:
        case SignatureScheme.mldsa65:
        case SignatureScheme.mldsa87:
        case SignatureScheme.DRAFT_slhdsa_sha2_128s:
        case SignatureScheme.DRAFT_slhdsa_sha2_128f:
        case SignatureScheme.DRAFT_slhdsa_sha2_192s:
        case SignatureScheme.DRAFT_slhdsa_sha2_192f:
        case SignatureScheme.DRAFT_slhdsa_sha2_256s:
        case SignatureScheme.DRAFT_slhdsa_sha2_256f:
        case SignatureScheme.DRAFT_slhdsa_shake_128s:
        case SignatureScheme.DRAFT_slhdsa_shake_128f:
        case SignatureScheme.DRAFT_slhdsa_shake_192s:
        case SignatureScheme.DRAFT_slhdsa_shake_192f:
        case SignatureScheme.DRAFT_slhdsa_shake_256s:
        case SignatureScheme.DRAFT_slhdsa_shake_256f:
        case SignatureScheme.sm2sig_sm3:
            return true;
        default:
        {
            short signature = SignatureScheme.getSignatureAlgorithm(signatureScheme);

            switch(SignatureScheme.getCryptoHashAlgorithm(signatureScheme))
            {
            case CryptoHashAlgorithm.md5:
                return SignatureAlgorithm.rsa == signature && hasSignatureAlgorithm(signature);
            default:
                return hasSignatureAlgorithm(signature) {
    }
    }

    public func hasSRPAuthentication(): Bool {
    return true
    }

    public func createHybridSecret(s1: TlsSecret, s2: TlsSecret): TlsSecret {
    return adoptLocalSecret(Arrays.concatenate(s1.extract(), s2.extract()))
    }

    public func createSecret(data: Array<Int8>): TlsSecret {
    try        {
            return adoptLocalSecret(Arrays.clone(data));
        }
    finally        {
            // TODO[tls-ops] Add this after checking all callers
//            if (data != null)
//            {
//                data.fill((byte)0);
//            }
        }
    }

    public func generateRSAPreMasterSecret(version: ProtocolVersion): TlsSecret {
    let data: Array<Int8> = Array<Int8>(48)
    getSecureRandom().nextBytes(data)
    TlsUtils.writeVersion(version, data, 0)
    return adoptLocalSecret(data)
    }

    public func cloneDigest(cryptoHashAlgorithm: Int64, digest: Digest): Digest {
    match (cryptoHashAlgorithm)        {
        case CryptoHashAlgorithm.md5:
            return new MD5Digest((MD5Digest)digest);
        case CryptoHashAlgorithm.sha1:
            return new SHA1Digest((SHA1Digest)digest);
        case CryptoHashAlgorithm.sha224:
            return new SHA224Digest((SHA224Digest)digest);
        case CryptoHashAlgorithm.sha256:
            return SHA256Digest.newInstance(digest);
        case CryptoHashAlgorithm.sha384:
            return new SHA384Digest((SHA384Digest)digest);
        case CryptoHashAlgorithm.sha512:
            return new SHA512Digest((SHA512Digest)digest);
        case CryptoHashAlgorithm.sm3:
            return new SM3Digest((SM3Digest)digest);
        case CryptoHashAlgorithm.gostr3411_2012_256:
            return new GOST3411_2012_256Digest((GOST3411_2012_256Digest)digest);
        default:
            throw new IllegalArgumentException("invalid CryptoHashAlgorithm: " + cryptoHashAlgorithm) {
    }
    }

    public func createDigest(cryptoHashAlgorithm: Int64): Digest {
    match (cryptoHashAlgorithm)        {
        case CryptoHashAlgorithm.md5:
            return new MD5Digest();
        case CryptoHashAlgorithm.sha1:
            return new SHA1Digest();
        case CryptoHashAlgorithm.sha224:
            return new SHA224Digest();
        case CryptoHashAlgorithm.sha256:
            return new SHA256Digest();
        case CryptoHashAlgorithm.sha384:
            return new SHA384Digest();
        case CryptoHashAlgorithm.sha512:
            return new SHA512Digest();
        case CryptoHashAlgorithm.sm3:
            return new SM3Digest();
        case CryptoHashAlgorithm.gostr3411_2012_256:
            return new GOST3411_2012_256Digest();
        default:
            throw new IllegalArgumentException("invalid CryptoHashAlgorithm: " + cryptoHashAlgorithm) {
    }
    }

    public func createHash(cryptoHashAlgorithm: Int64): TlsHash {
    return BcTlsHash(this, cryptoHashAlgorithm)
    }

    public func createBlockCipher(encryptionAlgorithm: Int64): BlockCipher {
    match (encryptionAlgorithm)        {
        case EncryptionAlgorithm._3DES_EDE_CBC:
            return createDESedeEngine();
        case EncryptionAlgorithm.AES_128_CBC:
        case EncryptionAlgorithm.AES_256_CBC:
            return createAESEngine();
        case EncryptionAlgorithm.ARIA_128_CBC:
        case EncryptionAlgorithm.ARIA_256_CBC:
            return createARIAEngine();
        case EncryptionAlgorithm.CAMELLIA_128_CBC:
        case EncryptionAlgorithm.CAMELLIA_256_CBC:
            return createCamelliaEngine();
        case EncryptionAlgorithm.SEED_CBC:
            return createSEEDEngine();
        case EncryptionAlgorithm.SM4_CBC:
            return createSM4Engine();
        default:
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    public func createCBCBlockCipher(blockCipher: BlockCipher): BlockCipher {
    return CBCBlockCipher.newInstance(blockCipher)
    }

    public func createChaCha20Poly1305(cryptoParams: TlsCryptoParameters): TlsCipher {
    return new TlsAEADCipher(cryptoParams, new BcChaCha20Poly1305(true), new BcChaCha20Poly1305(false), 32, 16,            TlsAEADCipher.AEAD_CHACHA20_POLY1305, null)
    }

    public func createCipher_AES_CCM(cryptoParams: TlsCryptoParameters, cipherKeySize: Int64, macSize: Int64): TlsAEADCipher {
    let encrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_AES_CCM(), true)
    let decrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_AES_CCM(), false)
    return TlsAEADCipher(cryptoParams, encrypt, decrypt, cipherKeySize, macSize, TlsAEADCipher.AEAD_CCM,            null)
    }

    public func createCipher_AES_GCM(cryptoParams: TlsCryptoParameters, cipherKeySize: Int64, macSize: Int64): TlsAEADCipher {
    let encrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_AES_GCM(), true)
    let decrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_AES_GCM(), false)
    return TlsAEADCipher(cryptoParams, encrypt, decrypt, cipherKeySize, macSize, TlsAEADCipher.AEAD_GCM, null)
    }

    public func createCipher_ARIA_GCM(cryptoParams: TlsCryptoParameters, cipherKeySize: Int64, macSize: Int64): TlsAEADCipher {
    let encrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_ARIA_GCM(), true)
    let decrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_ARIA_GCM(), false)
    return TlsAEADCipher(cryptoParams, encrypt, decrypt, cipherKeySize, macSize, TlsAEADCipher.AEAD_GCM, null)
    }

    public func createCipher_Camellia_GCM(cryptoParams: TlsCryptoParameters, cipherKeySize: Int64, macSize: Int64): TlsAEADCipher {
    let encrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_Camellia_GCM(), true)
    let decrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_Camellia_GCM(), false)
    return TlsAEADCipher(cryptoParams, encrypt, decrypt, cipherKeySize, macSize, TlsAEADCipher.AEAD_GCM, null)
    }

    public func createCipher_CBC(cryptoParams: TlsCryptoParameters, encryptionAlgorithm: Int64, cipherKeySize: Int64, macAlgorithm: Int64): TlsCipher {
    let encrypt: BcTlsBlockCipherImpl = new BcTlsBlockCipherImpl(createCBCBlockCipher(encryptionAlgorithm), true)
    let decrypt: BcTlsBlockCipherImpl = new BcTlsBlockCipherImpl(createCBCBlockCipher(encryptionAlgorithm), false)
    let clientMAC: TlsHMAC = createMAC(cryptoParams, macAlgorithm)
    let serverMAC: TlsHMAC = createMAC(cryptoParams, macAlgorithm)
    return TlsBlockCipher(cryptoParams, encrypt, decrypt, clientMAC, serverMAC, cipherKeySize)
    }

    public func createCipher_SM4_CCM(cryptoParams: TlsCryptoParameters): TlsAEADCipher {
    let encrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_SM4_CCM(), true)
    let decrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_SM4_CCM(), false)
    return TlsAEADCipher(cryptoParams, encrypt, decrypt, 16, 16, TlsAEADCipher.AEAD_CCM, null)
    }

    public func createCipher_SM4_GCM(cryptoParams: TlsCryptoParameters): TlsAEADCipher {
    let encrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_SM4_GCM(), true)
    let decrypt: BcTlsAEADCipherImpl = new BcTlsAEADCipherImpl(createAEADBlockCipher_SM4_GCM(), false)
    return TlsAEADCipher(cryptoParams, encrypt, decrypt, 16, 16, TlsAEADCipher.AEAD_GCM, null)
    }

    public func create13NullCipher(cryptoParams: TlsCryptoParameters, macAlgorithm: Int64): Tls13NullCipher {
    return new Tls13NullCipher(cryptoParams, createHMAC(macAlgorithm), createHMAC(macAlgorithm))
    }

    public func createNullCipher(cryptoParams: TlsCryptoParameters, macAlgorithm: Int64): TlsNullCipher {
    return new TlsNullCipher(cryptoParams, createMAC(cryptoParams, macAlgorithm),            createMAC(cryptoParams, macAlgorithm))
    }

    public func createAESEngine(): BlockCipher {
    return AESEngine.newInstance()
    }

    public func createARIAEngine(): BlockCipher {
    return ARIAEngine()
    }

    public func createCamelliaEngine(): BlockCipher {
    return CamelliaEngine()
    }

    public func createDESedeEngine(): BlockCipher {
    return DESedeEngine()
    }

    public func createSEEDEngine(): BlockCipher {
    return SEEDEngine()
    }

    public func createSM4Engine(): BlockCipher {
    return SM4Engine()
    }

    public func createCCMMode(engine: BlockCipher): AEADBlockCipher {
    return CCMBlockCipher.newInstance(engine)
    }

    public func createGCMMode(engine: BlockCipher): AEADBlockCipher {
    // TODO Consider allowing custom configuration of multiplier
    ltiplier        return GCMBlockCipher.newInstance(engine)
    }

    public func createAEADBlockCipher_AES_CCM(): AEADBlockCipher {
    return createCCMMode(createAESEngine())
    }

    public func createAEADBlockCipher_AES_GCM(): AEADBlockCipher {
    return createGCMMode(createAESEngine())
    }

    public func createAEADBlockCipher_ARIA_GCM(): AEADBlockCipher {
    return createGCMMode(createARIAEngine())
    }

    public func createAEADBlockCipher_Camellia_GCM(): AEADBlockCipher {
    return createGCMMode(createCamelliaEngine())
    }

    public func createAEADBlockCipher_SM4_CCM(): AEADBlockCipher {
    return createCCMMode(createSM4Engine())
    }

    public func createAEADBlockCipher_SM4_GCM(): AEADBlockCipher {
    return createGCMMode(createSM4Engine())
    }

    public func createHMAC(macAlgorithm: Int64): TlsHMAC {
    match (macAlgorithm)        {
        case MACAlgorithm.hmac_md5:
        case MACAlgorithm.hmac_sha1:
        case MACAlgorithm.hmac_sha256:
        case MACAlgorithm.hmac_sha384:
        case MACAlgorithm.hmac_sha512:
            return createHMACForHash(TlsCryptoUtils.getHashForHMAC(macAlgorithm));

        default:
            throw new IllegalArgumentException("invalid MACAlgorithm: " + macAlgorithm) {
    }
    }

    public func createHMACForHash(cryptoHashAlgorithm: Int64): TlsHMAC {
    return new BcTlsHMAC(new HMac(createDigest(cryptoHashAlgorithm)))
    }

    public func createHMAC_SSL(macAlgorithm: Int64): TlsHMAC {
    match (macAlgorithm)        {
        case MACAlgorithm.hmac_md5:
            return new BcSSL3HMAC(createDigest(CryptoHashAlgorithm.md5));
        case MACAlgorithm.hmac_sha1:
            return new BcSSL3HMAC(createDigest(CryptoHashAlgorithm.sha1));
        case MACAlgorithm.hmac_sha256:
            return new BcSSL3HMAC(createDigest(CryptoHashAlgorithm.sha256));
        case MACAlgorithm.hmac_sha384:
            return new BcSSL3HMAC(createDigest(CryptoHashAlgorithm.sha384));
        case MACAlgorithm.hmac_sha512:
            return new BcSSL3HMAC(createDigest(CryptoHashAlgorithm.sha512));
        default:
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    public func createMAC(cryptoParams: TlsCryptoParameters, macAlgorithm: Int64): TlsHMAC {
    if (TlsImplUtils.isSSL(cryptoParams))        {
            return createHMAC_SSL(macAlgorithm) {
    }
    else        {
            return createHMAC(macAlgorithm);
        }
    }

    public func createSRP6Client(srpConfig: TlsSRPConfig): TlsSRP6Client {
    let ng: Array<BigInt> = srpConfig.getExplicitNG()
    let srpGroup: SRP6GroupParameters = SRP6GroupParameters(ng[0], ng[1])
    let srp6Client: SRP6Client = SRP6Client()
    srp6Client.init(srpGroup, createDigest(CryptoHashAlgorithm.sha1), getSecureRandom())
    return BcTlsSRP6Client(srp6Client)
    }

    public func createSRP6Server(srpConfig: TlsSRPConfig, srpVerifier: BigInt): TlsSRP6Server {
    let ng: Array<BigInt> = srpConfig.getExplicitNG()
    let srpGroup: SRP6GroupParameters = SRP6GroupParameters(ng[0], ng[1])
    let srp6Server: SRP6Server = SRP6Server()
    srp6Server.init(srpGroup, srpVerifier, createDigest(CryptoHashAlgorithm.sha1), getSecureRandom())
    return BcTlsSRP6Server(srp6Server)
    }

    public func createSRP6VerifierGenerator(srpConfig: TlsSRPConfig): TlsSRP6VerifierGenerator {
    let ng: Array<BigInt> = srpConfig.getExplicitNG()
    let srp6VerifierGenerator: SRP6VerifierGenerator = SRP6VerifierGenerator()
    srp6VerifierGenerator.init(ng[0], ng[1], createDigest(CryptoHashAlgorithm.sha1))
    return BcTlsSRP6VerifierGenerator(srp6VerifierGenerator)
    }

    public func hkdfInit(cryptoHashAlgorithm: Int64): TlsSecret {
    return adoptLocalSecret(new byte[TlsCryptoUtils.getHashOutputSize(cryptoHashAlgorithm)])
    }

}