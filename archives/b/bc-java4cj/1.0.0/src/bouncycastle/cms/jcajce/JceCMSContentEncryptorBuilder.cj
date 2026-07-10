// JceCMSContentEncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::jcajce::io::CipherOutputStream
use bouncycastle::operator::DefaultSecretKeySizeProvider
use bouncycastle::operator::GenericKey
use bouncycastle::operator::MacCaptureStream
use bouncycastle::operator::OutputAEADEncryptor
use bouncycastle::operator::OutputEncryptor
use bouncycastle::operator::SecretKeySizeProvider
use bouncycastle::operator::jcajce::JceGenericKey
use bouncycastle::util::Strings
use javax::crypto::Cipher
use javax::crypto::KeyGenerator
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class JceCMSContentEncryptorBuilder {

    public func setEnableSha256HKdf(useSha256Hkdf: Bool): JceCMSContentEncryptorBuilder {
    if (useSha256Hkdf) {
        // eventually this will be the default.
            this.kdfAlgorithm = CMSObjectIdentifiers.id_alg_cek_hkdf_sha256;
    }
    else        {
            if (this.kdfAlgorithm != null)
            {
                if (this.kdfAlgorithm == CMSObjectIdentifiers.id_alg_cek_hkdf_sha256)
                {
                    this.kdfAlgorithm = null;
                }
                else
                {
                    throw new IllegalStateException("SHA256 HKDF not enabled");
                }
            }
        }
    return this
    }

    public func setProvider(provider: Provider): JceCMSContentEncryptorBuilder {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    return this
    }

    public func setSecureRandom(random: SecureRandom): JceCMSContentEncryptorBuilder {
    this.random = random
    return this
    }

    public func setAlgorithmParameters(algorithmParameters: AlgorithmParameters): JceCMSContentEncryptorBuilder {
    this.algorithmParameters = algorithmParameters
    return this
    }

    public func build(): OutputEncryptor {
    let keyGen: KeyGenerator = helper.createKeyGenerator(encryptionOID)
    random = CryptoServicesRegistrar.getSecureRandom(random)
    if (keySize < 0)        {
            keyGen.init(random) {
    }
    else        {
            keyGen.init(keySize, random);
        }
    return build(keyGen.generateKey())
    }

    public func applyKdf(kdfAlgorithm: ASN1ObjectIdentifier, params: AlgorithmParameters, random: SecureRandom) {
    // TODO: at the moment assumes HKDF with SHA256
    with SHA256            HKDFBytesGenerator kdf = new HKDFBytesGenerator(new SHA256Digest())
    let encKeyEncoded: Array<Int8> = encKey.getEncoded()
    try            {
                kdf.init(new HKDFParameters(encKeyEncoded, hkdfSalt, algorithmIdentifier.getEncoded(ASN1Encoding.DER)));
            }
    catch (IOException e)            {
                throw new CMSException("unable to encode enc algorithm parameters", e);
            }
    kdf.generateBytes(encKeyEncoded, 0, encKeyEncoded.size)
    let derivedKey: SecretKeySpec = new SecretKeySpec(encKeyEncoded, encKey.getAlgorithm())
    try            {
                cipher.init(Cipher.ENCRYPT_MODE, derivedKey, params, random);
            }
    catch (GeneralSecurityException e)            {
                throw new CMSException("unable to initialize cipher: " + e.getMessage(), e);
            }
    algorithmIdentifier = new AlgorithmIdentifier(kdfAlgorithm, algorithmIdentifier)
    }

    public func init(kdfAlgorithm: ASN1ObjectIdentifier, encryptionOID: ASN1ObjectIdentifier, encKey: SecretKey, params: AlgorithmParameters, random: SecureRandom) {
    this.encKey = encKey
    random = CryptoServicesRegistrar.getSecureRandom(random)
    this.cipher = helper.createCipher(encryptionOID)
    if (params == null)            {
                params = helper.generateParameters(encryptionOID, encKey, random) {
    }
    if (params != null)            {
                algorithmIdentifier = helper.getAlgorithmIdentifier(encryptionOID, params);

                if (kdfAlgorithm != null)
                {
                    applyKdf(kdfAlgorithm, params, random);
                }
                else
                {
                    try
                    {
                        cipher.init(Cipher.ENCRYPT_MODE, encKey, params, random);
                    }
                    catch (GeneralSecurityException e)
                    {
                        throw new CMSException("unable to initialize cipher: " + e.getMessage(), e) {
        ;
                    }
                }
    }
    else            {
                //
                // If params are null we try and second guess on them as some providers don't provide
                // algorithm parameter generation explicitly but instead generate them under the hood.
                //
                try
                { 
                    cipher.init(Cipher.ENCRYPT_MODE, encKey, params, random);
                }
                catch (GeneralSecurityException e)
                {
                    throw new CMSException("unable to initialize cipher: " + e.getMessage(), e);
                }

                params = cipher.getParameters();

                algorithmIdentifier = helper.getAlgorithmIdentifier(encryptionOID, params);

                if (kdfAlgorithm != null)
                {
                    applyKdf(kdfAlgorithm, params, random);
                }
            }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algorithmIdentifier
    }

    public func getOutputStream(dOut: OutputStream): OutputStream {
    return CipherOutputStream(dOut, cipher)
    }

    public func getKey(): GenericKey {
    return JceGenericKey(algorithmIdentifier, encKey)
    }

    public func getAADStream(): OutputStream {
    return null
    // TODO: okay this is awful, we could use AEADParameterSpec for earlier JDKs.
    }

    public func getMAC(): Array<Int8> {
    return macOut.getMac()
    }

    static public func checkForAEAD(): Bool {
    return false
    }

}