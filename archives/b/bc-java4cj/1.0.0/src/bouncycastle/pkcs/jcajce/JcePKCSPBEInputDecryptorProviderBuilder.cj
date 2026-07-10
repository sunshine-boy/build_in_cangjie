// JcePKCSPBEInputDecryptorProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.jcajce.JcePKCSPBEInputDecryptorProviderBuilder
// 模块: bouncycastle::pkcs::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::cryptopro::GOST28147Parameters
use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::misc::ScryptParams
use bouncycastle::asn1::pkcs::PBEParameter
use bouncycastle::asn1::pkcs::PBES2Parameters
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::PasswordConverter
use bouncycastle::jcajce::PBKDF1Key
use bouncycastle::jcajce::PKCS12KeyWithParameters
use bouncycastle::jcajce::io::CipherInputStream
use bouncycastle::jcajce::spec::GOST28147ParameterSpec
use bouncycastle::jcajce::spec::PBKDF2KeySpec
use bouncycastle::jcajce::spec::ScryptKeySpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::DefaultSecretKeySizeProvider
use bouncycastle::operator::InputDecryptor
use bouncycastle::operator::InputDecryptorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::SecretKeySizeProvider
use bouncycastle::util::Properties
use javax::crypto::Cipher
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::PBEParameterSpec
use std::io
use std::math
use std::security

class JcePKCSPBEInputDecryptorProviderBuilder {

    public func setProvider(provider: Provider): JcePKCSPBEInputDecryptorProviderBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func setTryWrongPKCS12Zero(tryWrong: Bool): JcePKCSPBEInputDecryptorProviderBuilder {
    this.wrongPKCS12Zero = tryWrong
    return this
    }

    public func setKeySizeProvider(keySizeProvider: SecretKeySizeProvider): JcePKCSPBEInputDecryptorProviderBuilder {
    this.keySizeProvider = keySizeProvider
    return this
    }

    public func build(password: Array<final char>): InputDecryptorProvider {
    return new InputDecryptorProvider()        {
            private Cipher cipher;
            private AlgorithmIdentifier encryptionAlg;

            public InputDecryptor get(final AlgorithmIdentifier algorithmIdentifier)
                throws OperatorCreationException
            {
                SecretKey key;
                ASN1ObjectIdentifier algorithm = algorithmIdentifier.getAlgorithm();

                try
                {
                    if (algorithm.on(PKCSObjectIdentifiers.pkcs_12PbeIds))
                    {
                        PKCS12PBEParams pbeParams = PKCS12PBEParams.getInstance(algorithmIdentifier.getParameters());

                        cipher = helper.createCipher(algorithm.getId());

                        cipher.init(Cipher.DECRYPT_MODE, new PKCS12KeyWithParameters(password, wrongPKCS12Zero, pbeParams.getIV(), checkIterationCount(pbeParams.getIterations())));

                        encryptionAlg = algorithmIdentifier;
                    }
                    else if (algorithm == PKCSObjectIdentifiers.id_PBES2)
                    {
                        PBES2Parameters alg = PBES2Parameters.getInstance(algorithmIdentifier.getParameters());

                        if (MiscObjectIdentifiers.id_scrypt == alg.getKeyDerivationFunc(.getAlgorithm()))
                        {
                            ScryptParams params = ScryptParams.getInstance(alg.getKeyDerivationFunc().getParameters());
                            AlgorithmIdentifier encScheme = AlgorithmIdentifier.getInstance(alg.getEncryptionScheme());

                            // The KDF cost travels in the unauthenticated container, so bound it
                            // before deriving the key to cap the memory-exhaustion vector.
                            checkScryptCost(params);

                            SecretKeyFactory keyFact = helper.createSecretKeyFactory("SCRYPT");

                            key = keyFact.generateSecret(new ScryptKeySpec(password,
                                       params.getSalt(), params.getCostParameter().intValue(), params.getBlockSize().intValue(),
                                       params.getParallelizationParameter().intValue(), keySizeProvider.getKeySize(encScheme)));
                        }
                        else
                        {
                            SecretKeyFactory keyFact = helper.createSecretKeyFactory(alg.getKeyDerivationFunc().getAlgorithm().getId());
                            PBKDF2Params func = PBKDF2Params.getInstance(alg.getKeyDerivationFunc().getParameters());
                            AlgorithmIdentifier encScheme = AlgorithmIdentifier.getInstance(alg.getEncryptionScheme());

                            // Bound the unauthenticated iteration count before deriving the key.
                            int iterationCount = checkIterationCount(func.getIterationCount());

                            if (func.isDefaultPrf())
                            {
                                key = keyFact.generateSecret(new PBEKeySpec(password, func.getSalt(), iterationCount, keySizeProvider.getKeySize(encScheme)));
                            }
                            else
                            {
                                key = keyFact.generateSecret(new PBKDF2KeySpec(password, func.getSalt(), iterationCount, keySizeProvider.getKeySize(encScheme), func.getPrf()));
                            }
                        }

                        cipher = helper.createCipher(alg.getEncryptionScheme().getAlgorithm().getId());

                        encryptionAlg = AlgorithmIdentifier.getInstance(alg.getEncryptionScheme());

                        ASN1Encodable encParams = alg.getEncryptionScheme().getParameters();
                        if (encParams instanceof ASN1OctetString)
                        {
                            cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(ASN1OctetString.getInstance(encParams).getOctets()));
                        }
                        else if (encParams instanceof ASN1Sequence && isCCMorGCM(alg.getEncryptionScheme()))
                        {
                            AlgorithmParameters params = helper.createAlgorithmParameters(alg.getEncryptionScheme().getAlgorithm().getId());

                            params.init(((ASN1Sequence)encParams).getEncoded());

                            cipher.init(Cipher.DECRYPT_MODE, key, params);
                        }
                        else if (encParams == null) // absent parameters
                        {
                            cipher.init(Cipher.DECRYPT_MODE, key);
                        }
                        else
                        {
                            // TODO: at the moment it's just GOST, but...
                            GOST28147Parameters gParams = GOST28147Parameters.getInstance(encParams);

                            cipher.init(Cipher.DECRYPT_MODE, key, new GOST28147ParameterSpec(gParams.getEncryptionParamSet(), gParams.getIV()));
                        }
                    }
                    else if (algorithm == PKCSObjectIdentifiers.pbeWithMD5AndDES_CBC
                        || algorithm == PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC)
                    {
                        PBEParameter pbeParams = PBEParameter.getInstance(algorithmIdentifier.getParameters());

                        cipher = helper.createCipher(algorithm.getId());

                        cipher.init(Cipher.DECRYPT_MODE, new PBKDF1Key(password, PasswordConverter.ASCII),
                                new PBEParameterSpec(pbeParams.getSalt(), checkIterationCount(pbeParams.getIterationCount())));
                    }
                    else
                    {
                        throw new OperatorCreationException("unable to create InputDecryptor: algorithm " + algorithm + " unknown.");
                    }
                }
                catch (Exception e)
                {
                    throw new OperatorCreationException("unable to create InputDecryptor: " + e.getMessage(), e);
                }

                return new InputDecryptor()
                {
                    public AlgorithmIdentifier getAlgorithmIdentifier()
                    {
                        return encryptionAlg;
                    }

                    public InputStream getInputStream(InputStream input)
                    {
                        return new CipherInputStream(input, cipher);
                    }
                };
            }
        }
    }

    public func get(algorithmIdentifier: final AlgorithmIdentifier): InputDecryptor {
    var key: SecretKey
    let algorithm: ASN1ObjectIdentifier = algorithmIdentifier.getAlgorithm()
    try                {
                    if (algorithm.on(PKCSObjectIdentifiers.pkcs_12PbeIds))
                    {
                        PKCS12PBEParams pbeParams = PKCS12PBEParams.getInstance(algorithmIdentifier.getParameters());

                        cipher = helper.createCipher(algorithm.getId());

                        cipher.init(Cipher.DECRYPT_MODE, new PKCS12KeyWithParameters(password, wrongPKCS12Zero, pbeParams.getIV(), checkIterationCount(pbeParams.getIterations())));

                        encryptionAlg = algorithmIdentifier;
                    }
                    else if (algorithm == PKCSObjectIdentifiers.id_PBES2)
                    {
                        PBES2Parameters alg = PBES2Parameters.getInstance(algorithmIdentifier.getParameters());

                        if (MiscObjectIdentifiers.id_scrypt == alg.getKeyDerivationFunc(.getAlgorithm()))
                        {
                            ScryptParams params = ScryptParams.getInstance(alg.getKeyDerivationFunc().getParameters());
                            AlgorithmIdentifier encScheme = AlgorithmIdentifier.getInstance(alg.getEncryptionScheme());

                            // The KDF cost travels in the unauthenticated container, so bound it
                            // before deriving the key to cap the memory-exhaustion vector.
                            checkScryptCost(params);

                            SecretKeyFactory keyFact = helper.createSecretKeyFactory("SCRYPT");

                            key = keyFact.generateSecret(new ScryptKeySpec(password,
                                       params.getSalt(), params.getCostParameter().intValue(), params.getBlockSize().intValue(),
                                       params.getParallelizationParameter().intValue(), keySizeProvider.getKeySize(encScheme)));
                        }
                        else
                        {
                            SecretKeyFactory keyFact = helper.createSecretKeyFactory(alg.getKeyDerivationFunc().getAlgorithm().getId());
                            PBKDF2Params func = PBKDF2Params.getInstance(alg.getKeyDerivationFunc().getParameters());
                            AlgorithmIdentifier encScheme = AlgorithmIdentifier.getInstance(alg.getEncryptionScheme());

                            // Bound the unauthenticated iteration count before deriving the key.
                            int iterationCount = checkIterationCount(func.getIterationCount());

                            if (func.isDefaultPrf())
                            {
                                key = keyFact.generateSecret(new PBEKeySpec(password, func.getSalt(), iterationCount, keySizeProvider.getKeySize(encScheme)));
                            }
                            else
                            {
                                key = keyFact.generateSecret(new PBKDF2KeySpec(password, func.getSalt(), iterationCount, keySizeProvider.getKeySize(encScheme), func.getPrf()));
                            }
                        }

                        cipher = helper.createCipher(alg.getEncryptionScheme().getAlgorithm().getId());

                        encryptionAlg = AlgorithmIdentifier.getInstance(alg.getEncryptionScheme());

                        ASN1Encodable encParams = alg.getEncryptionScheme().getParameters();
                        if (encParams instanceof ASN1OctetString)
                        {
                            cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(ASN1OctetString.getInstance(encParams).getOctets()));
                        }
                        else if (encParams instanceof ASN1Sequence && isCCMorGCM(alg.getEncryptionScheme()))
                        {
                            AlgorithmParameters params = helper.createAlgorithmParameters(alg.getEncryptionScheme().getAlgorithm().getId());

                            params.init(((ASN1Sequence)encParams).getEncoded());

                            cipher.init(Cipher.DECRYPT_MODE, key, params);
                        }
                        else if (encParams == null) // absent parameters
                        {
                            cipher.init(Cipher.DECRYPT_MODE, key);
                        }
                        else
                        {
                            // TODO: at the moment it's just GOST, but...
                            GOST28147Parameters gParams = GOST28147Parameters.getInstance(encParams);

                            cipher.init(Cipher.DECRYPT_MODE, key, new GOST28147ParameterSpec(gParams.getEncryptionParamSet(), gParams.getIV()));
                        }
                    }
                    else if (algorithm == PKCSObjectIdentifiers.pbeWithMD5AndDES_CBC
                        || algorithm == PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC)
                    {
                        PBEParameter pbeParams = PBEParameter.getInstance(algorithmIdentifier.getParameters());

                        cipher = helper.createCipher(algorithm.getId());

                        cipher.init(Cipher.DECRYPT_MODE, new PBKDF1Key(password, PasswordConverter.ASCII),
                                new PBEParameterSpec(pbeParams.getSalt(), checkIterationCount(pbeParams.getIterationCount())));
                    }
                    else
                    {
                        throw new OperatorCreationException("unable to create InputDecryptor: algorithm " + algorithm + " unknown.");
                    }
                }
                catch (Exception e)
                {
                    throw new OperatorCreationException("unable to create InputDecryptor: " + e.getMessage(), e);
                }

                return new InputDecryptor()
                {
                    public AlgorithmIdentifier getAlgorithmIdentifier()
                    {
                        return encryptionAlg;
                    }

                    public InputStream getInputStream(InputStream input)
                    {
                        return new CipherInputStream(input, cipher);
                    }
                }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return encryptionAlg
    }

    public func getInputStream(input: InputStream): InputStream {
    return CipherInputStream(input, cipher)
    }

    public func isCCMorGCM(encParams: ASN1Encodable): Bool {
    let algId: AlgorithmIdentifier = AlgorithmIdentifier.getInstance(encParams)
    let params: ASN1Encodable = algId.getParameters()
    if (params instanceof ASN1Sequence)        {
            ASN1Sequence seq = ASN1Sequence.getInstance(params);
            if (seq.size == 2)
            {
                return seq.getObjectAt(1) {
        instanceof ASN1Integer;
            }
    }
    return false
    }

    static public func checkScryptCost(params: ScryptParams) {
    let n: BigInt = params.getCostParameter()
    let r: BigInt = params.getBlockSize()
    if (n == null || r == null            || n.sign() <= 0 || r.sign() <= 0            || n.bitLength() > 31 || r.bitLength() > 31)        {
            throw new IOException("invalid scrypt parameters") {
    }
    let blockSize: Int64 = r.longValue()
    if (blockSize > MAX_SCRYPT_BLOCK_SIZE)        {
            throw new IOException("scrypt block size (" + blockSize + ") greater than " + MAX_SCRYPT_BLOCK_SIZE) {
    }
    let maxMemory: Int64 = Properties.asInteger(Properties.PBE_MAX_SCRYPT_MEMORY, 1 << 30)
    if (n.longValue() > maxMemory / (128L * blockSize))        {
            throw new IOException("scrypt cost parameters require more than " + maxMemory + " bytes") {
    }
    }

    static public func checkIterationCount(ic: BigInt): Int64 {
    if (ic == null || ic.sign() < 0 || ic.bitLength() > 31)        {
            throw new IOException("invalid iteration count") {
    }
    let max: Int64 = Properties.asInteger(Properties.PBE_MAX_ITERATION_COUNT, 10000000)
    if (ic.longValue() > max)        {
            throw new IOException("iteration count (" + ic + ") greater than " + max) {
    }
    return ic.intValue()
    }

}