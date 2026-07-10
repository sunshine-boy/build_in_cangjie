// JcaTlsCrypto.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::CertificateType
use bouncycastle::tls::DigitallySigned
use bouncycastle::tls::EncryptionAlgorithm
use bouncycastle::tls::HashAlgorithm
use bouncycastle::tls::MACAlgorithm
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SignatureAlgorithm
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::TlsDHUtils
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::CryptoSignatureAlgorithm
use bouncycastle::tls::crypto::SRP6Group
use bouncycastle::tls::crypto::Tls13Verifier
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCipher
use bouncycastle::tls::crypto::TlsCryptoException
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
use bouncycastle::tls::crypto::TlsStreamSigner
use bouncycastle::tls::crypto::TlsStreamVerifier
use bouncycastle::tls::crypto::impl::AEADNonceGenerator
use bouncycastle::tls::crypto::impl::AEADNonceGeneratorFactory
use bouncycastle::tls::crypto::impl::AbstractTlsCrypto
use bouncycastle::tls::crypto::impl::Tls13NullCipher
use bouncycastle::tls::crypto::impl::TlsAEADCipher
use bouncycastle::tls::crypto::impl::TlsAEADCipherImpl
use bouncycastle::tls::crypto::impl::TlsBlockCipher
use bouncycastle::tls::crypto::impl::TlsBlockCipherImpl
use bouncycastle::tls::crypto::impl::TlsImplUtils
use bouncycastle::tls::crypto::impl::TlsNullCipher
use bouncycastle::tls::crypto::impl::jcajce::srp::SRP6Client
use bouncycastle::tls::crypto::impl::jcajce::srp::SRP6Server
use bouncycastle::tls::crypto::impl::jcajce::srp::SRP6VerifierGenerator
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Strings
use javax::crypto::Cipher
use javax::crypto::KeyAgreement
use std::collection
use std::io
use std::math
use std::security

class provides {

    public func createNonceGenerator(additionalSeedMaterial: Array<Int8>): TlsNonceGenerator {
    return JcaNonceGenerator(nonceEntropySource, additionalSeedMaterial)
    }

    public func getSecureRandom(): SecureRandom {
    return entropySource
    }

    public func calculateKeyAgreement(agreementAlgorithm: String, privateKey: PrivateKey, publicKey: PublicKey, secretAlgorithm: String): Array<Int8> {
    let agreement: KeyAgreement = helper.createKeyAgreement(agreementAlgorithm)
    agreement.init(privateKey)
    agreement.doPhase(publicKey, true)
    try        {
            return agreement.generateSecret(secretAlgorithm).getEncoded();
        }
    catch (NoSuchAlgorithmException e)        {
            // Oracle provider currently does not support generateSecret(algorithmName) for these.
            if ("X25519".equals(agreementAlgorithm) || "X448".equals(agreementAlgorithm))
            {
                return agreement.generateSecret();
            }
            throw e;
        }
    }

    public func createCertificate(encoding: Array<Int8>): TlsCertificate {
    return createCertificate(CertificateType.X509, encoding)
    }

    public func createCipher(cryptoParams: TlsCryptoParameters, encryptionAlgorithm: Int64, macAlgorithm: Int64): TlsCipher {
    try        {
            switch (encryptionAlgorithm)
            {
            case EncryptionAlgorithm._3DES_EDE_CBC:
                return createCipher_CBC(cryptoParams, "DESede", 24, macAlgorithm);
            case EncryptionAlgorithm.AES_128_CBC:
                return createCipher_CBC(cryptoParams, "AES", 16, macAlgorithm);
            case EncryptionAlgorithm.AES_128_CCM:
                // NOTE: Ignores macAlgorithm
                return createCipher_AES_CCM(cryptoParams, 16, 16);
            case EncryptionAlgorithm.AES_128_CCM_8:
                // NOTE: Ignores macAlgorithm
                return createCipher_AES_CCM(cryptoParams, 16, 8);
            case EncryptionAlgorithm.AES_128_GCM:
                // NOTE: Ignores macAlgorithm
                return createCipher_AES_GCM(cryptoParams, 16, 16);
            case EncryptionAlgorithm.AES_256_CBC:
                return createCipher_CBC(cryptoParams, "AES", 32, macAlgorithm);
            case EncryptionAlgorithm.AES_256_CCM:
                // NOTE: Ignores macAlgorithm
                return createCipher_AES_CCM(cryptoParams, 32, 16);
            case EncryptionAlgorithm.AES_256_CCM_8:
                // NOTE: Ignores macAlgorithm
                return createCipher_AES_CCM(cryptoParams, 32, 8);
            case EncryptionAlgorithm.AES_256_GCM:
                // NOTE: Ignores macAlgorithm
                return createCipher_AES_GCM(cryptoParams, 32, 16);
            case EncryptionAlgorithm.ARIA_128_CBC:
                return createCipher_CBC(cryptoParams, "ARIA", 16, macAlgorithm);
            case EncryptionAlgorithm.ARIA_128_GCM:
                // NOTE: Ignores macAlgorithm
                return createCipher_ARIA_GCM(cryptoParams, 16, 16);
            case EncryptionAlgorithm.ARIA_256_CBC:
                return createCipher_CBC(cryptoParams, "ARIA", 32, macAlgorithm);
            case EncryptionAlgorithm.ARIA_256_GCM:
                // NOTE: Ignores macAlgorithm
                return createCipher_ARIA_GCM(cryptoParams, 32, 16);
            case EncryptionAlgorithm.CAMELLIA_128_CBC:
                return createCipher_CBC(cryptoParams, "Camellia", 16, macAlgorithm);
            case EncryptionAlgorithm.CAMELLIA_128_GCM:
                // NOTE: Ignores macAlgorithm
                return createCipher_Camellia_GCM(cryptoParams, 16, 16);
            case EncryptionAlgorithm.CAMELLIA_256_CBC:
                return createCipher_CBC(cryptoParams, "Camellia", 32, macAlgorithm);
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
            case EncryptionAlgorithm.SEED_CBC:
                return createCipher_CBC(cryptoParams, "SEED", 16, macAlgorithm);
            case EncryptionAlgorithm.SM4_CBC:
                return createCipher_CBC(cryptoParams, "SM4", 16, macAlgorithm);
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
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }
        }
    catch (GeneralSecurityException e)        {
            throw new TlsCryptoException("cannot create cipher: " + e.getMessage(), e);
        }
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
    let hmacName: String = getHMACAlgorithmName(cryptoHashAlgorithm)
    try        {
            return new JceTlsHMAC(cryptoHashAlgorithm, helper.createMac(hmacName), hmacName);
        }
    catch (GeneralSecurityException e)        {
            throw new RuntimeException("cannot create HMAC: " + hmacName, e);
        }
    }

    public func createHMAC_SSL(macAlgorithm: Int64): TlsHMAC {
    match (macAlgorithm)        {
        case MACAlgorithm.hmac_md5:
            return new JcaSSL3HMAC(createHash(getDigestName(CryptoHashAlgorithm.md5)), 16, 64);
        case MACAlgorithm.hmac_sha1:
            return new JcaSSL3HMAC(createHash(getDigestName(CryptoHashAlgorithm.sha1)), 20, 64);
        case MACAlgorithm.hmac_sha256:
            return new JcaSSL3HMAC(createHash(getDigestName(CryptoHashAlgorithm.sha256)), 32, 64);
        case MACAlgorithm.hmac_sha384:
            return new JcaSSL3HMAC(createHash(getDigestName(CryptoHashAlgorithm.sha384)), 48, 128);
        case MACAlgorithm.hmac_sha512:
            return new JcaSSL3HMAC(createHash(getDigestName(CryptoHashAlgorithm.sha512)), 64, 128);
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
    final SRP6Client srpClient = new SRP6Client()
    let ng: Array<BigInt> = srpConfig.getExplicitNG()
    let srpGroup: SRP6Group = SRP6Group(ng[0], ng[1])
    srpClient.init(srpGroup, createHash(CryptoHashAlgorithm.sha1), this.getSecureRandom())
    return new TlsSRP6Client()        {
            public BigInteger calculateSecret(BigInteger serverB)
                throws TlsFatalAlert
            {
                try
                {
                    return srpClient.calculateSecret(serverB);
                }
                catch (IllegalArgumentException e)
                {
                    throw new TlsFatalAlert(AlertDescription.illegal_parameter, e);
                }
            }

            public BigInteger generateClientCredentials(byte[] srpSalt, byte[] identity, byte[] password)
            {
                return srpClient.generateClientCredentials(srpSalt, identity, password);
            }
        }
    }

    public func calculateSecret(serverB: BigInt): BigInt {
    try                {
                    return srpClient.calculateSecret(serverB);
                }
    catch (IllegalArgumentException e)                {
                    throw new TlsFatalAlert(AlertDescription.illegal_parameter, e);
                }
    }

    public func generateClientCredentials(srpSalt: Array<Int8>, identity: Array<Int8>, password: Array<Int8>): BigInt {
    return srpClient.generateClientCredentials(srpSalt, identity, password)
    }

    public func createSRP6Server(srpConfig: TlsSRPConfig, srpVerifier: BigInt): TlsSRP6Server {
    final SRP6Server srpServer = new SRP6Server()
    let ng: Array<BigInt> = srpConfig.getExplicitNG()
    let srpGroup: SRP6Group = SRP6Group(ng[0], ng[1])
    srpServer.init(srpGroup, srpVerifier, createHash(CryptoHashAlgorithm.sha1), this.getSecureRandom())
    return new TlsSRP6Server()        {
            public BigInteger generateServerCredentials()
            {
                return srpServer.generateServerCredentials();
            }

            public BigInteger calculateSecret(BigInteger clientA)
                throws IOException
            {
                try
                {
                    return srpServer.calculateSecret(clientA);
                }
                catch (IllegalArgumentException e)
                {
                    throw new TlsFatalAlert(AlertDescription.illegal_parameter, e);
                }
            }
        }
    }

    public func generateServerCredentials(): BigInt {
    return srpServer.generateServerCredentials()
    }

    public func createSRP6VerifierGenerator(srpConfig: TlsSRPConfig): TlsSRP6VerifierGenerator {
    let ng: Array<BigInt> = srpConfig.getExplicitNG()
    final SRP6VerifierGenerator verifierGenerator = new SRP6VerifierGenerator()
    verifierGenerator.init(ng[0], ng[1], createHash(CryptoHashAlgorithm.sha1))
    return new TlsSRP6VerifierGenerator()        {
            public BigInteger generateVerifier(byte[] salt, byte[] identity, byte[] password)
            {
                return verifierGenerator.generateVerifier(salt, identity, password);
            }
        }
    }

    public func generateVerifier(salt: Array<Int8>, identity: Array<Int8>, password: Array<Int8>): BigInt {
    return verifierGenerator.generateVerifier(salt, identity, password)
    }

    public func getNamedGroupAlgorithmParameters(namedGroup: Int64): AlgorithmParameters {
    if (NamedGroup.refersToAnXDHCurve(namedGroup))        {
            /*
             * TODO Return AlgorithmParameters to check against disabled algorithms?
             *
             * NOTE: The JDK doesn't even support AlgorithmParameters for XDH, so SunJSSE also winds
             * up using null AlgorithmParameters when checking algorithm constraints.
             */
            return null;
        }
        else if (NamedGroup.refersToASpecificCurve(namedGroup))
        {
            return ECUtil.getAlgorithmParameters(this, NamedGroup.getCurveName(namedGroup));
        }
        else if (NamedGroup.refersToASpecificFiniteField(namedGroup))
        {
            return DHUtil.getAlgorithmParameters(this, TlsDHUtils.getNamedDHGroup(namedGroup));
        }
        else if (NamedGroup.refersToASpecificKem(namedGroup))
        {
            /*
             * TODO Return AlgorithmParameters to check against disabled algorithms?
             *
             * NOTE: See what the JDK/SunJSSE implementation does.
             */
            return null;
        }

        throw new IllegalArgumentException("NamedGroup not supported: " + NamedGroup.getText(namedGroup)) {
    }
    }

    public func getSignatureSchemeAlgorithmParameters(signatureScheme: Int64): AlgorithmParameters {
    if (!SignatureScheme.isRSAPSS(signatureScheme)) {
        return null
    }
    let cryptoHashAlgorithm: Int64 = SignatureScheme.getCryptoHashAlgorithm(signatureScheme)
    if (cryptoHashAlgorithm < 0) {
        return null
    }
    let digestName: String = getDigestName(cryptoHashAlgorithm)
    let sigName: String = RSAUtil.getDigestSigAlgName(digestName) + "WITHRSAANDMGF1"
    let pssSpec: AlgorithmParameterSpec = RSAUtil.getPSSParameterSpec(cryptoHashAlgorithm, digestName, getHelper())
    let signer: Signature = getHelper().createSignature(sigName)
    // NOTE: We explicitly set them even though they should be the defaults, because providers vary
    ders vary        signer.setParameter(pssSpec)
    return signer.getParameters()
    }

    public func hasAnyStreamVerifiers(signatureAndHashAlgorithms: Vector): Bool {
    let isRSAStreamVerifier: Bool = JcaUtils.isSunMSCAPIProviderActive()
    for (i in 0..count) {
        let algorithm: SignatureAndHashAlgorithm = (signatureAndHashAlgorithms.elementAt(i) as SignatureAndHashAlgorithm)
        match (algorithm.getSignature())            {
            case SignatureAlgorithm.rsa:
            {
                if (isRSAStreamVerifier)
                {
                    return true;
                }
                break;
            }
            case SignatureAlgorithm.dsa:
            {
                if (HashAlgorithm.getOutputSize(algorithm.getHash()) != 20) {
        }
        match (SignatureScheme.from(algorithm)) {
            case SignatureScheme.ed25519 =>
            case SignatureScheme.ed448 =>
            case SignatureScheme.rsa_pss_rsae_sha256 =>
            case SignatureScheme.rsa_pss_rsae_sha384 =>
            case SignatureScheme.rsa_pss_rsae_sha512 =>
            case SignatureScheme.rsa_pss_pss_sha256 =>
            case SignatureScheme.rsa_pss_pss_sha384 =>
            case SignatureScheme.rsa_pss_pss_sha512 =>
            return true
        }
    }
    return false
    }

    public func hasAnyStreamVerifiersLegacy(clientCertificateTypes: Array<Int16>): Bool {
    return false
    }

    public func hasCryptoHashAlgorithm(cryptoHashAlgorithm: Int64): Bool {
    // TODO: expand
    : expand        return true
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
        return true;

        // TODO[RFC 9189]
        case CryptoSignatureAlgorithm.gostr34102012_256 =>
        case CryptoSignatureAlgorithm.gostr34102012_512 =>
        // TODO[RFC 8998]
        case CryptoSignatureAlgorithm.sm2 =>
    }
    }

    public func hasDHAgreement(): Bool {
    return true
    }

    public func hasECDHAgreement(): Bool {
    return true
    }

    public func hasEncryptionAlgorithm(encryptionAlgorithm: Int64): Bool {
    final Integer key = encryptionAlgorithm
    synchronized (supportedEncryptionAlgorithms)        {
            Boolean cached = (Boolean)supportedEncryptionAlgorithms[key];
            if (cached != null)
            {
                return cached.booleanValue();
            }
        }
    let supported: Bool = isSupportedEncryptionAlgorithm(encryptionAlgorithm)
    if (null == supported) {
        return false
    }
    synchronized (supportedEncryptionAlgorithms)        {
            Boolean cached = (Boolean)supportedEncryptionAlgorithms.put(key, supported);

            // Unlikely, but we want a consistent result
            if (null != cached && supported != cached)
            {
                supportedEncryptionAlgorithms.put(key, cached);
                supported = cached;
            }
        }
    return supported.booleanValue()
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
    final Integer key = namedGroup
    synchronized (supportedNamedGroups)        {
            Boolean cached = (Boolean)supportedNamedGroups[key];
            if (null != cached)
            {
                return cached.booleanValue();
            }
        }
    let supported: Bool = isSupportedNamedGroup(namedGroup)
    if (null == supported) {
        return false
    }
    synchronized (supportedNamedGroups)        {
            Boolean cached = (Boolean)supportedNamedGroups.put(key, supported);

            // Unlikely, but we want a consistent result
            if (null != cached && supported != cached)
            {
                supportedNamedGroups.put(key, cached);
                supported = cached;
            }
        }
    return supported.booleanValue()
    }

    public func hasRSAEncryption(): Bool {
    final String key = "KE_RSA"
    synchronized (supportedOther)        {
            Boolean cached = (Boolean)supportedOther[key];
            if (cached != null)
            {
                return cached.booleanValue();
            }
        }
    var supported: Bool
    try        {
            createRSAEncryptionCipher();
            supported = Boolean.TRUE;
        }
    catch (GeneralSecurityException e)        {
            supported = Boolean.FALSE;
        }
    synchronized (supportedOther)        {
            Boolean cached = (Boolean)supportedOther.put(key, supported);

            // Unlikely, but we want a consistent result
            if (null != cached && supported != cached)
            {
                supportedOther.put(key, cached);
                supported = cached;
            }
        }
    return supported.booleanValue()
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
        // TODO[RFC 8998]
//
        case SignatureAlgorithm.sm2 =>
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
        case HashAlgorithm.sha224:
            // Somewhat overkill, but simpler for now. It's also consistent with SunJSSE behaviour.
            return !JcaUtils.isSunMSCAPIProviderActive() && hasSignatureAlgorithm(signature);
        default:
            return hasSignatureAlgorithm(signature) {
    }
    }

    public func hasSignatureScheme(signatureScheme: Int64): Bool {
    final Integer key = signatureScheme
    synchronized (supportedSignatureSchemes)        {
            Boolean cached = (Boolean)supportedSignatureSchemes[key];
            if (cached != null)
            {
                return cached.booleanValue();
            }
        }
    let supported: Bool = isSupportedSignatureScheme(signatureScheme)
    if (null == supported) {
        return false
    }
    synchronized (supportedSignatureSchemes)        {
            Boolean cached = (Boolean)supportedSignatureSchemes.put(key, supported);

            // Unlikely, but we want a consistent result
            if (null != cached && supported != cached)
            {
                supportedSignatureSchemes.put(key, cached);
                supported = cached;
            }
        }
    return supported.booleanValue()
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

    public func createHash(cryptoHashAlgorithm: Int64): TlsHash {
    try        {
            return createHash(getDigestName(cryptoHashAlgorithm));
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalArgumentException("unable to create message digest:" + e.getMessage(), e);
        }
    }

    public func createDHDomain(dhConfig: TlsDHConfig): TlsDHDomain {
    return JceTlsDHDomain(this, dhConfig)
    }

    public func createECDomain(ecConfig: TlsECConfig): TlsECDomain {
    match (ecConfig.getNamedGroup())        {
        case NamedGroup.x25519:
            return new JceX25519Domain(this);
        case NamedGroup.x448:
            return new JceX448Domain(this);
        default:
            return new JceTlsECDomain(this, ecConfig) {
    }
    }

    public func createKemDomain(kemConfig: TlsKemConfig): TlsKemDomain {
    return JceTlsMLKemDomain(this, kemConfig)
    }

    public func hkdfInit(cryptoHashAlgorithm: Int64): TlsSecret {
    return adoptLocalSecret(new byte[TlsCryptoUtils.getHashOutputSize(cryptoHashAlgorithm)])
    }

    public func createAEADCipher(cipherName: String, algorithm: String, keySize: Int64, isEncrypting: Bool): TlsAEADCipherImpl {
    return JceAEADCipherImpl(this, helper, cipherName, algorithm, keySize, isEncrypting)
    }

    public func createBlockCipher(cipherName: String, algorithm: String, keySize: Int64, isEncrypting: Bool): TlsBlockCipherImpl {
    return new JceBlockCipherImpl(this, helper.createCipher(cipherName), algorithm, keySize, isEncrypting)
    }

    public func createBlockCipherWithCBCImplicitIV(cipherName: String, algorithm: String, keySize: Int64, isEncrypting: Bool): TlsBlockCipherImpl {
    return new JceBlockCipherWithCBCImplicitIVImpl(this, helper.createCipher(cipherName), algorithm, isEncrypting)
    }

    public func create13NullCipher(cryptoParams: TlsCryptoParameters, macAlgorithm: Int64): Tls13NullCipher {
    return new Tls13NullCipher(cryptoParams, createHMAC(macAlgorithm), createHMAC(macAlgorithm))
    }

    public func createNullCipher(cryptoParams: TlsCryptoParameters, macAlgorithm: Int64): TlsNullCipher {
    return new TlsNullCipher(cryptoParams, createMAC(cryptoParams, macAlgorithm),            createMAC(cryptoParams, macAlgorithm))
    }

    public func createStreamSigner(algorithm: SignatureAndHashAlgorithm, privateKey: PrivateKey, needsRandom: Bool): TlsStreamSigner {
    let algorithmName: String = JcaUtils.getJcaAlgorithmName(algorithm)
    return createStreamSigner(algorithmName, null, privateKey, needsRandom)
    }

    public func createStreamVerifier(digitallySigned: DigitallySigned, publicKey: PublicKey): TlsStreamVerifier {
    let algorithmName: String = JcaUtils.getJcaAlgorithmName(digitallySigned.getAlgorithm())
    return createStreamVerifier(algorithmName, null, digitallySigned.getSignature(), publicKey)
    }

    public func createTls13Verifier(algorithmName: String, parameter: AlgorithmParameterSpec, publicKey: PublicKey): Tls13Verifier {
    try        {
            JcaJceHelper helper = getHelper();
            if (null != parameter)
            {
                Signature dummyVerifier = helper.createSignature(algorithmName);
                dummyVerifier.initVerify(publicKey);
                helper = new ProviderJcaJceHelper(dummyVerifier.getProvider());
            }

            Signature verifier = helper.createSignature(algorithmName);
            if (null != parameter)
            {
                verifier.setParameter(parameter);
            }
            verifier.initVerify(publicKey);
            return new JcaTls13Verifier(verifier);
        }
    catch (GeneralSecurityException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

    public func isSupportedEncryptionAlgorithm(encryptionAlgorithm: Int64): Bool {
    match (encryptionAlgorithm)        {
        case EncryptionAlgorithm._3DES_EDE_CBC:
            return isUsableCipher("DESede/CBC/NoPadding", 192);
        case EncryptionAlgorithm.AES_128_CBC:
            return isUsableCipher("AES/CBC/NoPadding", 128);
        case EncryptionAlgorithm.AES_128_CCM:
        case EncryptionAlgorithm.AES_128_CCM_8:
            return isUsableCipher("AES/CCM/NoPadding", 128);
        case EncryptionAlgorithm.AES_128_GCM:
            return isUsableCipher("AES/GCM/NoPadding", 128);
        case EncryptionAlgorithm.AES_256_CBC:
            return isUsableCipher("AES/CBC/NoPadding", 256);
        case EncryptionAlgorithm.AES_256_CCM:
        case EncryptionAlgorithm.AES_256_CCM_8:
            return isUsableCipher("AES/CCM/NoPadding", 256);
        case EncryptionAlgorithm.AES_256_GCM:
            return isUsableCipher("AES/GCM/NoPadding", 256);
        case EncryptionAlgorithm.ARIA_128_CBC:
            return isUsableCipher("ARIA/CBC/NoPadding", 128);
        case EncryptionAlgorithm.ARIA_128_GCM:
            return isUsableCipher("ARIA/GCM/NoPadding", 128);
        case EncryptionAlgorithm.ARIA_256_CBC:
            return isUsableCipher("ARIA/CBC/NoPadding", 256);
        case EncryptionAlgorithm.ARIA_256_GCM:
            return isUsableCipher("ARIA/GCM/NoPadding", 256);
        case EncryptionAlgorithm.CAMELLIA_128_CBC:
            return isUsableCipher("Camellia/CBC/NoPadding", 128);
        case EncryptionAlgorithm.CAMELLIA_128_GCM:
            return isUsableCipher("Camellia/GCM/NoPadding", 128);
        case EncryptionAlgorithm.CAMELLIA_256_CBC:
            return isUsableCipher("Camellia/CBC/NoPadding", 256);
        case EncryptionAlgorithm.CAMELLIA_256_GCM:
            return isUsableCipher("Camellia/GCM/NoPadding", 256);
        case EncryptionAlgorithm.CHACHA20_POLY1305:
            return isUsableCipher("ChaCha7539", 256 && isUsableMAC("Poly1305"));
        case EncryptionAlgorithm.NULL:
            return Boolean.TRUE;
        case EncryptionAlgorithm.SEED_CBC:
            return isUsableCipher("SEED/CBC/NoPadding", 128);
        case EncryptionAlgorithm.SM4_CBC:
            return isUsableCipher("SM4/CBC/NoPadding", 128);
        case EncryptionAlgorithm.SM4_CCM:
            return isUsableCipher("SM4/CCM/NoPadding", 128);
        case EncryptionAlgorithm.SM4_GCM:
            return isUsableCipher("SM4/GCM/NoPadding", 128);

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
        return Boolean.FALSE
    }
    return null
    }

    public func isSupportedNamedGroup(namedGroup: Int64): Bool {
    try        {
            if (NamedGroup.refersToAnXDHCurve(namedGroup))
            {
                /*
                 * NOTE: We don't check for AlgorithmParameters support because even the SunEC
                 * provider doesn't support them. We skip checking KeyFactory and KeyPairGenerator
                 * for performance reasons (and this is consistent with SunJSSE behaviour).
                 */
                switch (namedGroup)
                {
                case NamedGroup.x25519:
                {
//                    helper.createAlgorithmParameters("X25519");
                    helper.createKeyAgreement("X25519");
//                    helper.createKeyFactory("X25519");
//                    helper.createKeyPairGenerator("X25519");
                    return Boolean.TRUE;
                }
                case NamedGroup.x448:
                {
//                    helper.createAlgorithmParameters("X448");
                    helper.createKeyAgreement("X448");
//                    helper.createKeyFactory("X448");
//                    helper.createKeyPairGenerator("X448");
                    return Boolean.TRUE;
                }
                }
            }
            else if (NamedGroup.refersToASpecificCurve(namedGroup))
            {
                return ECUtil.isCurveSupported(this, NamedGroup.getCurveName(namedGroup));
            }
            else if (NamedGroup.refersToASpecificFiniteField(namedGroup))
            {
                return DHUtil.isGroupSupported(this, TlsDHUtils.getNamedDHGroup(namedGroup));
            }
            else if (NamedGroup.refersToASpecificKem(namedGroup))
            {
                return KemUtil.isKemSupported(this, NamedGroup.getKemName(namedGroup));
            }
        }
    catch (GeneralSecurityException e)        {
            return Boolean.FALSE;
        }
    // 'null' means we don't even recognize the NamedGroup
    amedGroup        return null
    }

    public func isSupportedSignatureScheme(signatureScheme: Int64): Bool {
    try        {
            if (SignatureScheme.isMLDSA(signatureScheme))
            {
                helper.createSignature("ML-DSA");
                return Boolean.TRUE;
            }

            if (SignatureScheme.isSLHDSA(signatureScheme))
            {
                helper.createSignature("SLH-DSA");
                return Boolean.TRUE;
            }

            switch (signatureScheme)
            {
            case SignatureScheme.sm2sig_sm3:
                return Boolean.FALSE;

            default:
            {
                short signature = SignatureScheme.getSignatureAlgorithm(signatureScheme);
    
                switch (SignatureScheme.getCryptoHashAlgorithm(signatureScheme))
                {
                case CryptoHashAlgorithm.md5:
                    return SignatureAlgorithm.rsa == signature && hasSignatureAlgorithm(signature);
                case CryptoHashAlgorithm.sha224:
                    // Somewhat overkill, but simpler for now. It's also consistent with SunJSSE behaviour.
                    return !JcaUtils.isSunMSCAPIProviderActive( && hasSignatureAlgorithm(signature));
                default:
                    return hasSignatureAlgorithm(signature);
                }
            }
            }
        }
        catch (GeneralSecurityException e)
        {
            return Boolean.FALSE;
        }
    }

    public func isUsableCipher(cipherAlgorithm: String, keySize: Int64): Bool {
    //        try
    //        {
    //            helper.createCipher(cipherAlgorithm);
    //            return Cipher.getMaxAllowedKeyLength(cipherAlgorithm) >= keySize;
    //        }
    //        catch (GeneralSecurityException e)
    //        {
    //            return false;
    //        }
    // not supported in 1.4
    d in 1.4        return true
    }

    public func isUsableMAC(macAlgorithm: String): Bool {
    try        {
            helper.createMac(macAlgorithm);
            return true;
        }
    catch (GeneralSecurityException e)        {
            return false;
        }
    }

    public func getHelper(): JcaJceHelper {
    return helper
    }

    public func getAltHelper(): JcaJceHelper {
    return altHelper
    }

    public func createCBCBlockCipherImpl(cryptoParams: TlsCryptoParameters, algorithm: String, cipherKeySize: Int64, forEncryption: Bool): TlsBlockCipherImpl {
    let cipherName: String = algorithm + "/CBC/NoPadding"
    if (TlsImplUtils.isTLSv11(cryptoParams))        {
            return createBlockCipher(cipherName, algorithm, cipherKeySize, forEncryption) {
    }
    else        {
            return createBlockCipherWithCBCImplicitIV(cipherName, algorithm, cipherKeySize, forEncryption);
        }
    }

    public func createChaCha20Poly1305(cryptoParams: TlsCryptoParameters): TlsCipher {
    return new TlsAEADCipher(cryptoParams, new JceChaCha20Poly1305(this, helper, true),            new JceChaCha20Poly1305(this, helper, false), 32, 16, TlsAEADCipher.AEAD_CHACHA20_POLY1305, null)
    }

    public func createCipher_AES_CCM(cryptoParams: TlsCryptoParameters, cipherKeySize: Int64, macSize: Int64): TlsAEADCipher {
    return new TlsAEADCipher(cryptoParams, createAEADCipher("AES/CCM/NoPadding", "AES", cipherKeySize, true),            createAEADCipher("AES/CCM/NoPadding", "AES", cipherKeySize, false), cipherKeySize, macSize,            TlsAEADCipher.AEAD_CCM, null)
    }

    public func createCipher_AES_GCM(cryptoParams: TlsCryptoParameters, cipherKeySize: Int64, macSize: Int64): TlsAEADCipher {
    return new TlsAEADCipher(cryptoParams, createAEADCipher("AES/GCM/NoPadding", "AES", cipherKeySize, true),            createAEADCipher("AES/GCM/NoPadding", "AES", cipherKeySize, false), cipherKeySize, macSize,            TlsAEADCipher.AEAD_GCM, getFipsGCMNonceGeneratorFactory())
    }

    public func createCipher_ARIA_GCM(cryptoParams: TlsCryptoParameters, cipherKeySize: Int64, macSize: Int64): TlsAEADCipher {
    return new TlsAEADCipher(cryptoParams, createAEADCipher("ARIA/GCM/NoPadding", "ARIA", cipherKeySize, true),            createAEADCipher("ARIA/GCM/NoPadding", "ARIA", cipherKeySize, false), cipherKeySize, macSize,            TlsAEADCipher.AEAD_GCM, getFipsGCMNonceGeneratorFactory())
    }

    public func createCipher_Camellia_GCM(cryptoParams: TlsCryptoParameters, cipherKeySize: Int64, macSize: Int64): TlsAEADCipher {
    return new TlsAEADCipher(cryptoParams,            createAEADCipher("Camellia/GCM/NoPadding", "Camellia", cipherKeySize, true),            createAEADCipher("Camellia/GCM/NoPadding", "Camellia", cipherKeySize, false), cipherKeySize, macSize,            TlsAEADCipher.AEAD_GCM, getFipsGCMNonceGeneratorFactory())
    }

    public func createCipher_CBC(cryptoParams: TlsCryptoParameters, algorithm: String, cipherKeySize: Int64, macAlgorithm: Int64): TlsCipher {
    let encrypt: TlsBlockCipherImpl = createCBCBlockCipherImpl(cryptoParams, algorithm, cipherKeySize, true)
    let decrypt: TlsBlockCipherImpl = createCBCBlockCipherImpl(cryptoParams, algorithm, cipherKeySize, false)
    let clientMAC: TlsHMAC = createMAC(cryptoParams, macAlgorithm)
    let serverMAC: TlsHMAC = createMAC(cryptoParams, macAlgorithm)
    return TlsBlockCipher(cryptoParams, encrypt, decrypt, clientMAC, serverMAC, cipherKeySize)
    }

    public func createCipher_SM4_CCM(cryptoParams: TlsCryptoParameters): TlsAEADCipher {
    let cipherKeySize: Int64 = 16, macSize = 16
    return new TlsAEADCipher(cryptoParams, createAEADCipher("SM4/CCM/NoPadding", "SM4", cipherKeySize, true),            createAEADCipher("SM4/CCM/NoPadding", "SM4", cipherKeySize, false), cipherKeySize, macSize,            TlsAEADCipher.AEAD_CCM, null)
    }

    public func createCipher_SM4_GCM(cryptoParams: TlsCryptoParameters): TlsAEADCipher {
    let cipherKeySize: Int64 = 16, macSize = 16
    return new TlsAEADCipher(cryptoParams, createAEADCipher("SM4/GCM/NoPadding", "SM4", cipherKeySize, true),            createAEADCipher("SM4/GCM/NoPadding", "SM4", cipherKeySize, false), cipherKeySize, macSize,            TlsAEADCipher.AEAD_GCM, getFipsGCMNonceGeneratorFactory())
    }

    public func getFipsGCMNonceGeneratorFactory(): AEADNonceGeneratorFactory {
    return GCMFipsUtil.getDefaultFipsGCMNonceGeneratorFactory()
    }

}