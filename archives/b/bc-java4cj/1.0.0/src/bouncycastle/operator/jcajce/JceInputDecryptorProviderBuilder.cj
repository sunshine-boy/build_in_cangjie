// JceInputDecryptorProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JceInputDecryptorProviderBuilder
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::cms::CCMParameters
use bouncycastle::asn1::cms::GCMParameters
use bouncycastle::asn1::cryptopro::GOST28147Parameters
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::util::OidCatalogue
use bouncycastle::jcajce::io::CipherInputStream
use bouncycastle::jcajce::spec::AEADParameterSpec
use bouncycastle::jcajce::spec::GOST28147ParameterSpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::InputDecryptor
use bouncycastle::operator::InputDecryptorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use javax::crypto::SecretKey
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class JceInputDecryptorProviderBuilder {

    public func setProvider(provider: Provider): JceInputDecryptorProviderBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(keyBytes: Array<Int8>): InputDecryptorProvider {
    final byte[] encKeyBytes = Arrays.clone(keyBytes)
    return new InputDecryptorProvider()        {
            private Cipher cipher;
            private AlgorithmIdentifier encryptionAlg;

            public InputDecryptor get(final AlgorithmIdentifier algorithmIdentifier)
                throws OperatorCreationException
            {
                encryptionAlg = algorithmIdentifier;

                ASN1ObjectIdentifier algorithm = algorithmIdentifier.getAlgorithm();

                try
                {
                    cipher = helper.createCipher(algorithm.getId());
                    SecretKey key = new SecretKeySpec(encKeyBytes, algorithm.getId());
                    
                    ASN1Encodable encParams = algorithmIdentifier.getParameters();

                    if (OidCatalogue.isGCM(algorithm))
                    {
                        // RFC 5084 / RFC 3565 GCMParameters: nonce + icvLen (bytes).
                        GCMParameters gcm = GCMParameters.getInstance(encParams);
                        cipher.init(Cipher.DECRYPT_MODE, key,
                            new AEADParameterSpec(gcm.getNonce(), gcm.getIcvLen() * 8));
                    }
                    else if (OidCatalogue.isCCM(algorithm))
                    {
                        // RFC 5084 CCMParameters share the GCMParameters shape
                        // (nonce + icvLen); BC's CCM JCE init accepts a
                        // GCMParameterSpec with the tag length in bits.
                        CCMParameters ccm = CCMParameters.getInstance(encParams);
                        cipher.init(Cipher.DECRYPT_MODE, key,
                            new AEADParameterSpec(ccm.getNonce(), ccm.getIcvLen() * 8));
                    }
                    else if (encParams instanceof ASN1OctetString)
                    {
                        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(ASN1OctetString.getInstance(encParams).getOctets()));
                    }
                    else
                    {
                        // Last resort: GOST 28147 parameters.
                        GOST28147Parameters gParams = GOST28147Parameters.getInstance(encParams);

                        cipher.init(Cipher.DECRYPT_MODE, key, new GOST28147ParameterSpec(gParams.getEncryptionParamSet(), gParams.getIV()));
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
    encryptionAlg = algorithmIdentifier
    let algorithm: ASN1ObjectIdentifier = algorithmIdentifier.getAlgorithm()
    try                {
                    cipher = helper.createCipher(algorithm.getId());
                    SecretKey key = new SecretKeySpec(encKeyBytes, algorithm.getId());
                    
                    ASN1Encodable encParams = algorithmIdentifier.getParameters();

                    if (OidCatalogue.isGCM(algorithm))
                    {
                        // RFC 5084 / RFC 3565 GCMParameters: nonce + icvLen (bytes).
                        GCMParameters gcm = GCMParameters.getInstance(encParams);
                        cipher.init(Cipher.DECRYPT_MODE, key,
                            new AEADParameterSpec(gcm.getNonce(), gcm.getIcvLen() * 8));
                    }
                    else if (OidCatalogue.isCCM(algorithm))
                    {
                        // RFC 5084 CCMParameters share the GCMParameters shape
                        // (nonce + icvLen); BC's CCM JCE init accepts a
                        // GCMParameterSpec with the tag length in bits.
                        CCMParameters ccm = CCMParameters.getInstance(encParams);
                        cipher.init(Cipher.DECRYPT_MODE, key,
                            new AEADParameterSpec(ccm.getNonce(), ccm.getIcvLen() * 8));
                    }
                    else if (encParams instanceof ASN1OctetString)
                    {
                        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(ASN1OctetString.getInstance(encParams).getOctets()));
                    }
                    else
                    {
                        // Last resort: GOST 28147 parameters.
                        GOST28147Parameters gParams = GOST28147Parameters.getInstance(encParams);

                        cipher.init(Cipher.DECRYPT_MODE, key, new GOST28147ParameterSpec(gParams.getEncryptionParamSet(), gParams.getIV()));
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

}