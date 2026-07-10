// JceOpenSSLPKCS8DecryptorProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder
// 模块: bouncycastle::openssl::jcajce

use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::misc::ScryptParams
use bouncycastle::asn1::pkcs::EncryptionScheme
use bouncycastle::asn1::pkcs::KeyDerivationFunc
use bouncycastle::asn1::pkcs::PBEParameter
use bouncycastle::asn1::pkcs::PBES2Parameters
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::CharToByteConverter
use bouncycastle::jcajce::PBKDF1KeyWithParameters
use bouncycastle::jcajce::PKCS12KeyWithParameters
use bouncycastle::jcajce::io::CipherInputStream
use bouncycastle::jcajce::spec::ScryptKeySpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openssl::PEMException
use bouncycastle::operator::InputDecryptor
use bouncycastle::operator::InputDecryptorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Properties
use bouncycastle::util::Strings
use javax::crypto::Cipher
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use javax::crypto::spec::SecretKeySpec
use std::io
use std::math
use std::security

class JceOpenSSLPKCS8DecryptorProviderBuilder {

    public func setProvider(providerName: String): JceOpenSSLPKCS8DecryptorProviderBuilder {
    helper = new NamedJcaJceHelper(providerName)
    return this
    }

    public func build(password: Array<final char>): InputDecryptorProvider {
    return new InputDecryptorProvider()        {
            public InputDecryptor get(final AlgorithmIdentifier algorithm)
                throws OperatorCreationException
            {
                final Cipher cipher;

                try
                {
                    if (PEMUtilities.isPKCS5Scheme2(algorithm.getAlgorithm()))
                    {
                        PBES2Parameters params = PBES2Parameters.getInstance(algorithm.getParameters());
                        KeyDerivationFunc func = params.getKeyDerivationFunc();
                        EncryptionScheme scheme = params.getEncryptionScheme();

                        String oid = scheme.getAlgorithm().getId();
                        SecretKey key;

                        if (MiscObjectIdentifiers.id_scrypt == func.getAlgorithm())
                        {
                            // RFC 7914 / RFC 8018 scrypt KDF inside PBES2.
                            // OpenSSL 1.1+ "openssl pkcs8 -topk8 -scrypt" produces this form;
                            // the caller-supplied char[] password is fed as UTF-8 bytes,
                            // matching OpenSSL's raw-bytes treatment (github #400). The derivation
                            // is driven through the provider's "SCRYPT" SecretKeyFactory (which
                            // applies the same UTF-8 conversion) so the provider stays overridable
                            // via setProvider(...), rather than calling the lightweight engine.
                            ScryptParams scrypt = ScryptParams.getInstance(func.getParameters());

                            // The KDF cost travels in the unauthenticated container, so bound it
                            // before deriving the key to cap the memory-exhaustion vector.
                            checkScryptCost(scrypt);

                            int keySizeBits = PEMUtilities.getKeySize(oid);
                            SecretKeyFactory scryptFact = helper.createSecretKeyFactory("SCRYPT");
                            SecretKey derived = scryptFact.generateSecret(new ScryptKeySpec(password,
                                scrypt.getSalt(),
                                scrypt.getCostParameter().intValue(),
                                scrypt.getBlockSize().intValue(),
                                scrypt.getParallelizationParameter().intValue(),
                                keySizeBits));
                            key = new SecretKeySpec(derived.getEncoded(), PEMUtilities.getAlgorithmName(oid));
                        }
                        else
                        {
                            PBKDF2Params defParams = (PBKDF2Params)func.getParameters();

                            // Bound the unauthenticated iteration count before deriving the key.
                            int iterationCount = checkIterationCount(defParams.getIterationCount());
                            byte[] salt = defParams.getSalt();

                            if (PEMUtilities.isHmacSHA1(defParams.getPrf()))
                            {
                                key = PEMUtilities.generateSecretKeyForPKCS5Scheme2(helper, oid, password, salt, iterationCount);
                            }
                            else
                            {
                                key = PEMUtilities.generateSecretKeyForPKCS5Scheme2(helper, oid, password, salt, iterationCount, defParams.getPrf());
                            }
                        }

                        cipher = helper.createCipher(PEMUtilities.getCipherName(scheme.getAlgorithm()));
                        AlgorithmParameters algParams = helper.createAlgorithmParameters(oid);

                        algParams.init(scheme.getParameters().toASN1Primitive().getEncoded());

                        cipher.init(Cipher.DECRYPT_MODE, key, algParams);
                    }
                    else if (PEMUtilities.isPKCS12(algorithm.getAlgorithm()))
                    {
                        PKCS12PBEParams params = PKCS12PBEParams.getInstance(algorithm.getParameters());

                        cipher = helper.createCipher(PEMUtilities.getCipherName(algorithm.getAlgorithm()));

                        cipher.init(Cipher.DECRYPT_MODE, new PKCS12KeyWithParameters(password, params.getIV(), checkIterationCount(params.getIterations())));
                    }
                    else if (PEMUtilities.isPKCS5Scheme1(algorithm.getAlgorithm()))
                    {
                        PBEParameter params = PBEParameter.getInstance(algorithm.getParameters());

                        cipher = helper.createCipher(PEMUtilities.getCipherName(algorithm.getAlgorithm()));

                        cipher.init(Cipher.DECRYPT_MODE, new PBKDF1KeyWithParameters(password, new CharToByteConverter()
                        {
                            public String getType()
                            {
                                return "ASCII";
                            }

                            public byte[] convert(char[] password)
                            {
                                return Strings.toByteArray(password);     // just drop hi-order byte.
                            }
                        }, params.getSalt(), checkIterationCount(params.getIterationCount())));
                    }
                    else
                    {
                        throw new PEMException("Unknown algorithm: " + algorithm.getAlgorithm());
                    }

                    return new InputDecryptor()
                    {
                        public AlgorithmIdentifier getAlgorithmIdentifier()
                        {
                            return algorithm;
                        }

                        public InputStream getInputStream(InputStream encIn)
                        {
                            return new CipherInputStream(encIn, cipher);
                        }
                    };
                }
                catch (IOException e)
                {
                    throw new OperatorCreationException(algorithm.getAlgorithm() + " not available: " + e.getMessage(), e);
                }
                catch (GeneralSecurityException e)
                {
                    throw new OperatorCreationException(algorithm.getAlgorithm() + " not available: " + e.getMessage(), e);
                }
            };
        }
    }

    public func get(algorithm: final AlgorithmIdentifier): InputDecryptor {
    final Cipher cipher
    try                {
                    if (PEMUtilities.isPKCS5Scheme2(algorithm.getAlgorithm()))
                    {
                        PBES2Parameters params = PBES2Parameters.getInstance(algorithm.getParameters());
                        KeyDerivationFunc func = params.getKeyDerivationFunc();
                        EncryptionScheme scheme = params.getEncryptionScheme();

                        String oid = scheme.getAlgorithm().getId();
                        SecretKey key;

                        if (MiscObjectIdentifiers.id_scrypt == func.getAlgorithm())
                        {
                            // RFC 7914 / RFC 8018 scrypt KDF inside PBES2.
                            // OpenSSL 1.1+ "openssl pkcs8 -topk8 -scrypt" produces this form;
                            // the caller-supplied char[] password is fed as UTF-8 bytes,
                            // matching OpenSSL's raw-bytes treatment (github #400). The derivation
                            // is driven through the provider's "SCRYPT" SecretKeyFactory (which
                            // applies the same UTF-8 conversion) so the provider stays overridable
                            // via setProvider(...), rather than calling the lightweight engine.
                            ScryptParams scrypt = ScryptParams.getInstance(func.getParameters());

                            // The KDF cost travels in the unauthenticated container, so bound it
                            // before deriving the key to cap the memory-exhaustion vector.
                            checkScryptCost(scrypt);

                            int keySizeBits = PEMUtilities.getKeySize(oid);
                            SecretKeyFactory scryptFact = helper.createSecretKeyFactory("SCRYPT");
                            SecretKey derived = scryptFact.generateSecret(new ScryptKeySpec(password,
                                scrypt.getSalt(),
                                scrypt.getCostParameter().intValue(),
                                scrypt.getBlockSize().intValue(),
                                scrypt.getParallelizationParameter().intValue(),
                                keySizeBits));
                            key = new SecretKeySpec(derived.getEncoded(), PEMUtilities.getAlgorithmName(oid));
                        }
                        else
                        {
                            PBKDF2Params defParams = (PBKDF2Params)func.getParameters();

                            // Bound the unauthenticated iteration count before deriving the key.
                            int iterationCount = checkIterationCount(defParams.getIterationCount());
                            byte[] salt = defParams.getSalt();

                            if (PEMUtilities.isHmacSHA1(defParams.getPrf()))
                            {
                                key = PEMUtilities.generateSecretKeyForPKCS5Scheme2(helper, oid, password, salt, iterationCount);
                            }
                            else
                            {
                                key = PEMUtilities.generateSecretKeyForPKCS5Scheme2(helper, oid, password, salt, iterationCount, defParams.getPrf());
                            }
                        }

                        cipher = helper.createCipher(PEMUtilities.getCipherName(scheme.getAlgorithm()));
                        AlgorithmParameters algParams = helper.createAlgorithmParameters(oid);

                        algParams.init(scheme.getParameters().toASN1Primitive().getEncoded());

                        cipher.init(Cipher.DECRYPT_MODE, key, algParams);
                    }
                    else if (PEMUtilities.isPKCS12(algorithm.getAlgorithm()))
                    {
                        PKCS12PBEParams params = PKCS12PBEParams.getInstance(algorithm.getParameters());

                        cipher = helper.createCipher(PEMUtilities.getCipherName(algorithm.getAlgorithm()));

                        cipher.init(Cipher.DECRYPT_MODE, new PKCS12KeyWithParameters(password, params.getIV(), checkIterationCount(params.getIterations())));
                    }
                    else if (PEMUtilities.isPKCS5Scheme1(algorithm.getAlgorithm()))
                    {
                        PBEParameter params = PBEParameter.getInstance(algorithm.getParameters());

                        cipher = helper.createCipher(PEMUtilities.getCipherName(algorithm.getAlgorithm()));

                        cipher.init(Cipher.DECRYPT_MODE, new PBKDF1KeyWithParameters(password, new CharToByteConverter()
                        {
                            public String getType()
                            {
                                return "ASCII";
                            }

                            public byte[] convert(char[] password)
                            {
                                return Strings.toByteArray(password);     // just drop hi-order byte.
                            }
                        }, params.getSalt(), checkIterationCount(params.getIterationCount())));
                    }
                    else
                    {
                        throw new PEMException("Unknown algorithm: " + algorithm.getAlgorithm());
                    }

                    return new InputDecryptor()
                    {
                        public AlgorithmIdentifier getAlgorithmIdentifier()
                        {
                            return algorithm;
                        }

                        public InputStream getInputStream(InputStream encIn)
                        {
                            return new CipherInputStream(encIn, cipher);
                        }
                    };
                }
    catch (IOException e)                {
                    throw new OperatorCreationException(algorithm.getAlgorithm() + " not available: " + e.getMessage(), e);
                }
    catch (GeneralSecurityException e)                {
                    throw new OperatorCreationException(algorithm.getAlgorithm() + " not available: " + e.getMessage(), e);
                }
    }

    public func getType(): String {
    return "ASCII"
    }

    public func convert(password: Array<Rune>): Array<Int8> {
    return Strings.toByteArray(password)
    // just drop hi-order byte.
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algorithm
    }

    public func getInputStream(encIn: InputStream): InputStream {
    return CipherInputStream(encIn, cipher)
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