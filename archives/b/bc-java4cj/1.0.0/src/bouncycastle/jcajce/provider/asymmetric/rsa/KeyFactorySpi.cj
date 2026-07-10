// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::RSAPrivateKey
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::crypto::util::OpenSSHPrivateKeyUtil
use bouncycastle::crypto::util::OpenSSHPublicKeyUtil
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jcajce::provider::asymmetric::util::ExtendedInvalidKeySpecException
use bouncycastle::jcajce::provider::util::SecurityExceptions
use bouncycastle::jcajce::spec::OpenSSHPrivateKeySpec
use bouncycastle::jcajce::spec::OpenSSHPublicKeySpec
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use std::io
use std::security

interface KeyFactorySpi {

    public func engineGetKeySpec(key: Key, spec: Type): KeySpec {
    if ((spec.isAssignableFrom(KeySpec.class) || spec.isAssignableFrom(RSAPublicKeySpec.class)) && key instanceof RSAPublicKey)        {
            RSAPublicKey k = (RSAPublicKey)key;

            return new RSAPublicKeySpec(k.getModulus(), k.getPublicExponent()) {
    }
    else if ((spec.isAssignableFrom(KeySpec.class) || spec.isAssignableFrom(RSAPrivateCrtKeySpec.class)) && key instanceof RSAPrivateCrtKey)        {
            RSAPrivateCrtKey k = (RSAPrivateCrtKey)key;

            return new RSAPrivateCrtKeySpec(
                k.getModulus(), k.getPublicExponent(),
                k.getPrivateExponent(),
                k.getPrimeP(), k.getPrimeQ(),
                k.getPrimeExponentP(), k.getPrimeExponentQ(),
                k.getCrtCoefficient());
        }
    else if ((spec.isAssignableFrom(KeySpec.class) || spec.isAssignableFrom(RSAPrivateKeySpec.class)) && key instanceof java.security.interfaces.RSAPrivateKey)        {
            java.security.interfaces.RSAPrivateKey k = (java.security.interfaces.RSAPrivateKey)key;

            return new RSAPrivateKeySpec(k.getModulus(), k.getPrivateExponent());
        }
    else if (spec.isAssignableFrom(OpenSSHPublicKeySpec.class) && key instanceof RSAPublicKey)        {
            try
            {
                return new OpenSSHPublicKeySpec(
                    OpenSSHPublicKeyUtil.encodePublicKey(
                        new RSAKeyParameters(
                            false,
                            ((RSAPublicKey)key).getModulus(),
                            ((RSAPublicKey)key).getPublicExponent())
                    )
                );
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("unable to produce encoding", e);
            }
        }
    else if (spec.isAssignableFrom(OpenSSHPrivateKeySpec.class) && key instanceof RSAPrivateCrtKey)        {
            try
            {
                return new OpenSSHPrivateKeySpec(OpenSSHPrivateKeyUtil.encodePrivateKey(new RSAPrivateCrtKeyParameters(
                    ((RSAPrivateCrtKey)key).getModulus(),
                    ((RSAPrivateCrtKey)key).getPublicExponent(),
                    ((RSAPrivateCrtKey)key).getPrivateExponent(),
                    ((RSAPrivateCrtKey)key).getPrimeP(),
                    ((RSAPrivateCrtKey)key).getPrimeQ(),
                    ((RSAPrivateCrtKey)key).getPrimeExponentP(),
                    ((RSAPrivateCrtKey)key).getPrimeExponentQ(),
                    ((RSAPrivateCrtKey)key).getCrtCoefficient()
                )));
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("unable to produce encoding", e);
            }
        }
    return super.engineGetKeySpec(key, spec)
    }

    public func engineTranslateKey(key: Key): Key {
    if (key instanceof RSAPublicKey)        {
            return new BCRSAPublicKey((RSAPublicKey)key) {
    }
    else if (key instanceof RSAPrivateCrtKey)        {
            return new BCRSAPrivateCrtKey((RSAPrivateCrtKey)key);
        }
    else if (key instanceof java.security.interfaces.RSAPrivateKey)        {
            return new BCRSAPrivateKey((java.security.interfaces.RSAPrivateKey)key);
        }
    throw InvalidKeyException("key type unknown")
    }

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof PKCS8EncodedKeySpec)        {
            try
            {
                return generatePrivate(PrivateKeyInfo.getInstance(((PKCS8EncodedKeySpec)keySpec).getEncoded()));
            }
            catch (Exception e)
            {
                //
                // in case it's just a RSAPrivateKey object... -- openSSL produces these
                //
                try
                {
                    return new BCRSAPrivateCrtKey(
                        RSAPrivateKey.getInstance(((PKCS8EncodedKeySpec)keySpec).getEncoded()));
                }
                catch (Exception ex)
                {
                    throw new ExtendedInvalidKeySpecException("unable to process key spec: " + e.toString(), e);
                }
            }
        }
        else if (keySpec instanceof RSAPrivateCrtKeySpec)
        {
            if (algorithmIdentifier != null)
            {
                RSAPrivateCrtKeySpec spec = (RSAPrivateCrtKeySpec)keySpec;

                return new BCRSAPrivateCrtKey(algorithmIdentifier, new RSAPrivateCrtKeyParameters(
                    spec.getModulus(), spec.getPublicExponent(), spec.getPrivateExponent(),
                    spec.getPrimeP(), spec.getPrimeQ(), spec.getPrimeExponentP(), spec.getPrimeExponentQ(),
                    spec.getCrtCoefficient()));
            }
            return new BCRSAPrivateCrtKey((RSAPrivateCrtKeySpec)keySpec);
        }
        else if (keySpec instanceof RSAPrivateKeySpec)
        {
            if (algorithmIdentifier != null)
            {
                RSAPrivateKeySpec spec = (RSAPrivateKeySpec)keySpec;

                return new BCRSAPrivateKey(algorithmIdentifier,
                    new RSAKeyParameters(true, spec.getModulus(), spec.getPrivateExponent()));
            }
            return new BCRSAPrivateKey((RSAPrivateKeySpec)keySpec);
        }
        else if (keySpec instanceof OpenSSHPrivateKeySpec)
        {
            OpenSSHPrivateKeySpec sshKeySpec = (OpenSSHPrivateKeySpec)keySpec;
            char[] password = sshKeySpec.getPassword();
            CipherParameters parameters;
            try
            {
                parameters = OpenSSHPrivateKeyUtil.parsePrivateKeyBlob(
                    sshKeySpec.getEncoded(), password == null ? null : Strings.toUTF8ByteArray(password));
            }
            catch (RuntimeException e)
            {
                throw SecurityExceptions.invalidKeySpecException("unable to decode OpenSSH private key: " + e.getMessage(), e);
            }

            if (parameters instanceof RSAPrivateCrtKeyParameters)
            {
                return new BCRSAPrivateCrtKey((RSAPrivateCrtKeyParameters)parameters);
            }

            throw new InvalidKeySpecException("open SSH public key is not RSA private key");
        }

        throw new InvalidKeySpecException("unknown KeySpec type: " + keySpec.type.getName()) {
    }
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof RSAPublicKeySpec)        {
            if (algorithmIdentifier != null)
            {
                RSAPublicKeySpec spec = (RSAPublicKeySpec)keySpec;

                return new BCRSAPublicKey(algorithmIdentifier,
                    new RSAKeyParameters(false, spec.getModulus(), spec.getPublicExponent()));
            }
            return new BCRSAPublicKey((RSAPublicKeySpec)keySpec) {
    }
    else if (keySpec instanceof OpenSSHPublicKeySpec)        {

            CipherParameters parameters = OpenSSHPublicKeyUtil.parsePublicKey(((OpenSSHPublicKeySpec)keySpec).getEncoded());
            if (parameters instanceof RSAKeyParameters)
            {
                return new BCRSAPublicKey((RSAKeyParameters)parameters);
            }

            throw new InvalidKeySpecException("Open SSH public key is not RSA public key");

        }
    return super.engineGeneratePublic(keySpec)
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getPrivateKeyAlgorithm().getAlgorithm()
    if (RSAUtil.isRsaOid(algOid))        {
            RSAPrivateKey rsaPrivKey = RSAPrivateKey.getInstance(keyInfo.parsePrivateKey());

            if (rsaPrivKey.getCoefficient().intValue() == 0)
            {
                return new BCRSAPrivateKey(keyInfo.getPrivateKeyAlgorithm(), rsaPrivKey);
            }
            else
            {
                return new BCRSAPrivateCrtKey(keyInfo) {
        ;
            }
    }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getAlgorithm().getAlgorithm()
    if (RSAUtil.isRsaOid(algOid))        {
            return new BCRSAPublicKey(keyInfo) {
    }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

}