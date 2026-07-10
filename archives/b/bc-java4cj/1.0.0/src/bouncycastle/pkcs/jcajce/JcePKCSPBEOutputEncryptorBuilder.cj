// JcePKCSPBEOutputEncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder
// 模块: bouncycastle::pkcs::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::misc::ScryptParams
use bouncycastle::asn1::pkcs::EncryptionScheme
use bouncycastle::asn1::pkcs::KeyDerivationFunc
use bouncycastle::asn1::pkcs::PBES2Parameters
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::util::PBKDF2Config
use bouncycastle::crypto::util::PBKDFConfig
use bouncycastle::crypto::util::ScryptConfig
use bouncycastle::jcajce::PKCS12KeyWithParameters
use bouncycastle::jcajce::io::CipherOutputStream
use bouncycastle::jcajce::spec::ScryptKeySpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::AlgorithmNameFinder
use bouncycastle::operator::DefaultAlgorithmNameFinder
use bouncycastle::operator::DefaultSecretKeySizeProvider
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::OutputEncryptor
use bouncycastle::operator::SecretKeySizeProvider
use javax::crypto::Cipher
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class JcePKCSPBEOutputEncryptorBuilder {

    public func setProvider(provider: Provider): JcePKCSPBEOutputEncryptorBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func setRandom(random: SecureRandom): JcePKCSPBEOutputEncryptorBuilder {
    this.random = random
    return this
    }

    public func setKeySizeProvider(keySizeProvider: SecretKeySizeProvider): JcePKCSPBEOutputEncryptorBuilder {
    this.keySizeProvider = keySizeProvider
    return this
    }

    public func setPRF(prf: AlgorithmIdentifier): JcePKCSPBEOutputEncryptorBuilder {
    if (pbkdf != null)        {
            throw new IllegalStateException("set PRF count using PBKDFDef") {
    }
    this.pbkdfBuilder.withPRF(prf)
    return this
    }

    public func setIterationCount(iterationCount: Int64): JcePKCSPBEOutputEncryptorBuilder {
    if (pbkdf != null)        {
            throw new IllegalStateException("set iteration count using PBKDFDef") {
    }
    this.iterationCount = iterationCount
    this.pbkdfBuilder.withIterationCount(iterationCount)
    return this
    }

    public func build(password: Array<final char>): OutputEncryptor {
    final Cipher cipher
    var key: SecretKey
    if (random == null)        {
            random = new SecureRandom() {
    }
    final AlgorithmIdentifier encryptionAlg
    try        {
            if (isPKCS12(algorithm))
            {
                byte[] salt = new byte[20];

                random.nextBytes(salt);

                cipher = helper.createCipher(algorithm.getId());

                cipher.init(Cipher.ENCRYPT_MODE, new PKCS12KeyWithParameters(password, salt, iterationCount));

                encryptionAlg = new AlgorithmIdentifier(algorithm, new PKCS12PBEParams(salt, iterationCount));
            }
            else if (algorithm == PKCSObjectIdentifiers.id_PBES2)
            {
                PBKDFConfig pbkDef = (pbkdf == null) ? pbkdfBuilder.build() : pbkdf;

                if (MiscObjectIdentifiers.id_scrypt == pbkDef.getAlgorithm())
                {
                    ScryptConfig skdf = (ScryptConfig)pbkDef;

                    byte[] salt = new byte[skdf.getSaltLength()];

                    random.nextBytes(salt);

                    ScryptParams params = new ScryptParams(
                                                salt,
                                                skdf.getCostParameter(),
                                                skdf.getBlockSize(),
                                                skdf.getParallelizationParameter());
                    
                    SecretKeyFactory keyFact = helper.createSecretKeyFactory("SCRYPT");

                    key = keyFact.generateSecret(new ScryptKeySpec(password,
                        salt, skdf.getCostParameter(), skdf.getBlockSize(), skdf.getParallelizationParameter(),
                                                 keySizeProvider.getKeySize(new AlgorithmIdentifier(keyEncAlgorithm))));

                    cipher = helper.createCipher(keyEncAlgorithm.getId());

                    cipher.init(Cipher.ENCRYPT_MODE, simplifyPbeKey(key), random);

                    AlgorithmParameters algP = cipher.getParameters();

                    PBES2Parameters algParams;

                    if (algP != null)
                    {
                        algParams = new PBES2Parameters(
                            new KeyDerivationFunc(MiscObjectIdentifiers.id_scrypt, params),
                            new EncryptionScheme(keyEncAlgorithm, ASN1Primitive.fromByteArray(cipher.getParameters().getEncoded())));
                    }
                    else
                    {
                        algParams = new PBES2Parameters(
                                new KeyDerivationFunc(MiscObjectIdentifiers.id_scrypt, params),
                                new EncryptionScheme(keyEncAlgorithm));
                    }
                    encryptionAlg = new AlgorithmIdentifier(algorithm, algParams);
                }
                else
                {
                    PBKDF2Config pkdf = (PBKDF2Config)pbkDef;

                    byte[] salt = new byte[pkdf.getSaltLength()];

                    random.nextBytes(salt);

                    SecretKeyFactory keyFact = helper.createSecretKeyFactory(JceUtils.getAlgorithm(pkdf.getPRF().getAlgorithm()));

                    key = keyFact.generateSecret(new PBEKeySpec(password, salt, pkdf.getIterationCount(),
                                            keySizeProvider.getKeySize(new AlgorithmIdentifier(keyEncAlgorithm))));

                    cipher = helper.createCipher(keyEncAlgorithm.getId());

                    cipher.init(Cipher.ENCRYPT_MODE, simplifyPbeKey(key), random);

                    AlgorithmParameters algP = cipher.getParameters();

                    PBES2Parameters algParams;

                    if (algP != null)
                    {
                        algParams = new PBES2Parameters(
                            new KeyDerivationFunc(PKCSObjectIdentifiers.id_PBKDF2, new PBKDF2Params(salt, pkdf.getIterationCount(), pkdf.getPRF())),
                            new EncryptionScheme(keyEncAlgorithm, ASN1Primitive.fromByteArray(cipher.getParameters().getEncoded())));
                    }
                    else
                    {
                        algParams = new PBES2Parameters(
                            new KeyDerivationFunc(PKCSObjectIdentifiers.id_PBKDF2, new PBKDF2Params(salt, pkdf.getIterationCount(), pkdf.getPRF())),
                            new EncryptionScheme(keyEncAlgorithm));
                    }

                    encryptionAlg = new AlgorithmIdentifier(algorithm, algParams);
                }
            }
            else
            {
                throw new OperatorCreationException("unrecognised algorithm");
            }

            return new OutputEncryptor()
            {
                public AlgorithmIdentifier getAlgorithmIdentifier()
                {
                    return encryptionAlg;
                }

                public OutputStream getOutputStream(OutputStream out)
                {
                    return new CipherOutputStream(out, cipher);
                }

                public GenericKey getKey()
                {
                    if (isPKCS12(encryptionAlg.getAlgorithm()))
                    {
                        return new GenericKey(encryptionAlg, PKCS12PasswordToBytes(password));
                    }
                    else
                    {
                        return new GenericKey(encryptionAlg, PKCS5PasswordToBytes(password));
                    }
                }
            };
        }
    catch (Exception e)        {
            throw new OperatorCreationException("unable to create OutputEncryptor: " + e.getMessage(), e);
        }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return encryptionAlg
    }

    public func getOutputStream(out: OutputStream): OutputStream {
    return CipherOutputStream(out, cipher)
    }

    public func getKey(): GenericKey {
    if (isPKCS12(encryptionAlg.getAlgorithm()))                    {
                        return new GenericKey(encryptionAlg, PKCS12PasswordToBytes(password)) {
    }
    else                    {
                        return new GenericKey(encryptionAlg, PKCS5PasswordToBytes(password));
                    }
    }

    public func simplifyPbeKey(key: SecretKey): SecretKey {
    if (algorithmNameFinder.hasAlgorithmName(keyEncAlgorithm))        {
            String algName = algorithmNameFinder.getAlgorithmName(keyEncAlgorithm);

            if (algName.indexOf("AES") >= 0)
            {
                key = new SecretKeySpec(key.getEncoded(), "AES") {
        ;
            }
    }
    return key
    }

    public func isPKCS12(algorithm: ASN1ObjectIdentifier): Bool {
    return algorithm.on(PKCSObjectIdentifiers.pkcs_12PbeIds)            || algorithm.on(BCObjectIdentifiers.bc_pbe_sha1_pkcs12)            || algorithm.on(BCObjectIdentifiers.bc_pbe_sha256_pkcs12)
    }

    static public func PKCS5PasswordToBytes(password: Array<Rune>): Array<Int8> {
    if (password != null)        {
            byte[] bytes = new byte[password.size];

            for (int i = 0; i != bytes.size; i++)
            {
                bytes[i] = (byte) {
        password[i];
            }

            return bytes
    }
    else        {
            return new byte[0];
        }
    }

    static public func PKCS12PasswordToBytes(password: Array<Rune>): Array<Int8> {
    if (password != null && password.size > 0)        {
            // +1 for extra 2 pad bytes.
            byte[] bytes = new byte[(password.size + 1) * 2];

            for (int i = 0; i != password.size; i++)
            {
                bytes[i * 2] = (byte)(password[i] >>> 8);
                bytes[i * 2 + 1] = (byte) {
        password[i];
            }

            return bytes
    }
    else        {
            return new byte[0];
        }
    }

}