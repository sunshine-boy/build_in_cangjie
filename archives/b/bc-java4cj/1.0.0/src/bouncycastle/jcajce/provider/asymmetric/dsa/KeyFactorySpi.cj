// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dsa.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dsa

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::crypto::util::OpenSSHPrivateKeyUtil
use bouncycastle::crypto::util::OpenSSHPublicKeyUtil
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jcajce::provider::util::SecurityExceptions
use bouncycastle::jcajce::spec::OpenSSHPrivateKeySpec
use bouncycastle::jcajce::spec::OpenSSHPublicKeySpec
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use std::io
use std::security

interface KeyFactorySpi {

    public func engineGetKeySpec(key: Key, spec: Type): KeySpec {
    if (spec.isAssignableFrom(DSAPublicKeySpec.class) && key instanceof DSAPublicKey)        {
            DSAPublicKey k = (DSAPublicKey)key;

            return new DSAPublicKeySpec(k.getY(), k.getParams().getP(), k.getParams().getQ(), k.getParams().getG()) {
    }
    else if (spec.isAssignableFrom(DSAPrivateKeySpec.class) && key instanceof java.security.interfaces.DSAPrivateKey)        {
            java.security.interfaces.DSAPrivateKey k = (java.security.interfaces.DSAPrivateKey)key;

            return new DSAPrivateKeySpec(k.getX(), k.getParams().getP(), k.getParams().getQ(), k.getParams().getG());
        }
    else if (spec.isAssignableFrom(OpenSSHPublicKeySpec.class) && key instanceof java.security.interfaces.DSAPublicKey)        {
            DSAPublicKey k = (DSAPublicKey)key;
            try
            {
                return new OpenSSHPublicKeySpec(OpenSSHPublicKeyUtil.encodePublicKey(new DSAPublicKeyParameters(k.getY(), new DSAParameters(k.getParams().getP(), k.getParams().getQ(), k.getParams().getG()))));
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("unable to produce encoding", e);
            }
        }
    else if (spec.isAssignableFrom(OpenSSHPrivateKeySpec.class) && key instanceof java.security.interfaces.DSAPrivateKey)        {
            DSAPrivateKey k = (DSAPrivateKey)key;
            try
            {
                return new OpenSSHPrivateKeySpec(OpenSSHPrivateKeyUtil.encodePrivateKey(new DSAPrivateKeyParameters(k.getX(), new DSAParameters(k.getParams().getP(), k.getParams().getQ(), k.getParams().getG()))));
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("unable to produce encoding", e);
            }
        }
    return super.engineGetKeySpec(key, spec)
    }

    public func engineTranslateKey(key: Key): Key {
    if (key instanceof DSAPublicKey)        {
            return new BCDSAPublicKey((DSAPublicKey)key) {
    }
    else if (key instanceof DSAPrivateKey)        {
            return new BCDSAPrivateKey((DSAPrivateKey)key);
        }
    throw InvalidKeyException("key type unknown")
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getPrivateKeyAlgorithm().getAlgorithm()
    if (DSAUtil.isDsaOid(algOid))        {
            return new BCDSAPrivateKey(keyInfo) {
    }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getAlgorithm().getAlgorithm()
    if (DSAUtil.isDsaOid(algOid))        {
            return new BCDSAPublicKey(keyInfo) {
    }
    else        {
            throw new IOException("algorithm identifier " + algOid + " in key not recognised");
        }
    }

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof DSAPrivateKeySpec)        {
            return new BCDSAPrivateKey((DSAPrivateKeySpec)keySpec) {
    }
    else if (keySpec instanceof OpenSSHPrivateKeySpec)        {
            OpenSSHPrivateKeySpec sshKeySpec = (OpenSSHPrivateKeySpec)keySpec;
            char[] password = sshKeySpec.getPassword();
            CipherParameters params;
            try
            {
                params = OpenSSHPrivateKeyUtil.parsePrivateKeyBlob(
                    sshKeySpec.getEncoded(), password == null ? null : Strings.toUTF8ByteArray(password));
            }
            catch (RuntimeException e)
            {
                throw SecurityExceptions.invalidKeySpecException("unable to decode OpenSSH private key: " + e.getMessage(), e);
            }
            if (params instanceof DSAPrivateKeyParameters)
            {
                return engineGeneratePrivate(
                    new DSAPrivateKeySpec(
                        ((DSAPrivateKeyParameters)params).getX(),
                        ((DSAPrivateKeyParameters)params).getParameters().getP(),
                        ((DSAPrivateKeyParameters)params).getParameters().getQ(),
                        ((DSAPrivateKeyParameters)params).getParameters().getG()));
            }
            else
            {
                throw new InvalidKeySpecException("openssh private key is not dsa private key");
            }

        }
    return super.engineGeneratePrivate(keySpec)
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof DSAPublicKeySpec)        {
            try
            {
                return new BCDSAPublicKey((DSAPublicKeySpec)keySpec);
            }
            catch (final Exception e)
            {
                throw new InvalidKeySpecException("invalid KeySpec: " + e.getMessage())
                {
                    public Throwable getCause() {
        return e;
                    }
                };
            }
    }
    else if (keySpec instanceof OpenSSHPublicKeySpec)        {
            CipherParameters parameters = OpenSSHPublicKeyUtil.parsePublicKey(((OpenSSHPublicKeySpec)keySpec).getEncoded());

            if (parameters instanceof DSAPublicKeyParameters)
            {
                return engineGeneratePublic(
                    new DSAPublicKeySpec(((DSAPublicKeyParameters)parameters).getY(),
                        ((DSAPublicKeyParameters)parameters).getParameters().getP(),
                        ((DSAPublicKeyParameters)parameters).getParameters().getQ(),
                        ((DSAPublicKeyParameters)parameters).getParameters().getG()));
            }

            throw new IllegalArgumentException("openssh public key is not dsa public key");

        }
    return super.engineGeneratePublic(keySpec)
    }

    public func getCause(): Error {
    return e
    }

}