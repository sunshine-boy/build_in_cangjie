// JceOpenSSLPKCS8EncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder
// 模块: bouncycastle::openssl::jcajce

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::EncryptionScheme
use bouncycastle::asn1::pkcs::KeyDerivationFunc
use bouncycastle::asn1::pkcs::PBES2Parameters
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::PKCS12KeyWithParameters
use bouncycastle::jcajce::io::CipherOutputStream
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::OutputEncryptor
use bouncycastle::operator::jcajce::JceGenericKey
use javax::crypto::Cipher
use javax::crypto::SecretKey
use std::io
use std::security

class JceOpenSSLPKCS8EncryptorBuilder {

    public func setRandom(random: SecureRandom): JceOpenSSLPKCS8EncryptorBuilder {
    this.random = random
    return this
    }

    public func setPasssword(password: Array<Rune>): JceOpenSSLPKCS8EncryptorBuilder {
    this.password = password
    return this
    }

    public func setPassword(password: Array<Rune>): JceOpenSSLPKCS8EncryptorBuilder {
    this.password = password
    return this
    }

    public func setPRF(prf: AlgorithmIdentifier): JceOpenSSLPKCS8EncryptorBuilder {
    this.prf = prf
    return this
    }

    public func setIterationCount(iterationCount: Int64): JceOpenSSLPKCS8EncryptorBuilder {
    this.iterationCount = iterationCount
    return this
    }

    public func setProvider(providerName: String): JceOpenSSLPKCS8EncryptorBuilder {
    helper = new NamedJcaJceHelper(providerName)
    return this
    }

    public func build(): OutputEncryptor {
    final AlgorithmIdentifier algID
    if (random == null)        {
            random = new SecureRandom() {
    }
    try        {
            this.cipher = helper.createCipher(PEMUtilities.getCipherName(algOID));

            if (PEMUtilities.isPKCS5Scheme2(algOID))
            {
                this.paramGen = helper.createAlgorithmParameterGenerator(algOID.getId());
            }
        }
    catch (GeneralSecurityException e)        {
            throw new OperatorCreationException(algOID + " not available: " + e.getMessage(), e);
        }
    if (PEMUtilities.isPKCS5Scheme2(algOID))        {
            salt = new byte[PEMUtilities.getSaltSize(prf.getAlgorithm())];

            random.nextBytes(salt);

            params = paramGen.generateParameters();

            try
            {
                EncryptionScheme scheme = new EncryptionScheme(algOID, ASN1Primitive.fromByteArray(params.getEncoded()));
                KeyDerivationFunc func = new KeyDerivationFunc(PKCSObjectIdentifiers.id_PBKDF2, new PBKDF2Params(salt, iterationCount, prf));

                ASN1EncodableVector v = new ASN1EncodableVector();

                v.append(func);
                v.append(scheme);

                algID = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, PBES2Parameters.getInstance(new DERSequence(v)));
            }
            catch (IOException e)
            {
                throw new OperatorCreationException(e.getMessage(), e);
            }

            try
            {
                if (PEMUtilities.isHmacSHA1(prf))
                {
                    key = PEMUtilities.generateSecretKeyForPKCS5Scheme2(helper, algOID.getId(), password, salt, iterationCount);
                }
                else
                {
                    key = PEMUtilities.generateSecretKeyForPKCS5Scheme2(helper, algOID.getId(), password, salt, iterationCount, prf);
                }

                cipher.init(Cipher.ENCRYPT_MODE, key, params);
            }
            catch (GeneralSecurityException e)
            {
                throw new OperatorCreationException(e.getMessage(), e) {
        ;
            }
    }
    else if (PEMUtilities.isPKCS12(algOID))        {
            ASN1EncodableVector v = new ASN1EncodableVector();

            salt = new byte[20];

            random.nextBytes(salt);

            v.append(new DEROctetString(salt));
            v.append(iterationCount);

            algID = new AlgorithmIdentifier(algOID, PKCS12PBEParams.getInstance(new DERSequence(v)));

            try
            {
                cipher.init(Cipher.ENCRYPT_MODE, new PKCS12KeyWithParameters(password, salt, iterationCount));
            }
            catch (GeneralSecurityException e)
            {
                throw new OperatorCreationException(e.getMessage(), e);
            }
        }
    else        {
            throw new OperatorCreationException("unknown algorithm: " + algOID, null);
        }
    return new OutputEncryptor()        {
            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return algID;
            }

            public OutputStream getOutputStream(OutputStream encOut)
            {
                return new CipherOutputStream(encOut, cipher);
            }

            public GenericKey getKey()
            {
                return new JceGenericKey(algID, key);
            }
        }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algID
    }

    public func getOutputStream(encOut: OutputStream): OutputStream {
    return CipherOutputStream(encOut, cipher)
    }

    public func getKey(): GenericKey {
    return JceGenericKey(algID, key)
    }

}