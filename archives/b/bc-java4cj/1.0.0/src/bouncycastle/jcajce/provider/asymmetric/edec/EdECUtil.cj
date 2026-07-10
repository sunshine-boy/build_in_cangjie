// EdECUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.EdECUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::util::PrivateKeyFactory
use bouncycastle::crypto::util::PublicKeyFactory
use std::security

class for {

    static public func generatePublicKeyParameter(key: PublicKey): AsymmetricKeyParameter {
    if (key instanceof BCXDHPublicKey)        {
            return ((BCXDHPublicKey)key).engineGetKeyParameters() {
    }
    else if (key instanceof BCEdDSAPublicKey)        {
            return ((BCEdDSAPublicKey)key).engineGetKeyParameters();
        }
    else        {
            // see if we can build a key from key.getEncoded()
            try
            {
                byte[] bytes = key.getEncoded();

                if (bytes == null)
                {
                    throw new InvalidKeyException("no encoding for EdEC/XDH public key");
                }

                return PublicKeyFactory.createKey(bytes);
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("cannot identify EdEC/XDH public key: " + e.getMessage());
            }
        }
    }

    static public func generatePrivateKeyParameter(key: PrivateKey): AsymmetricKeyParameter {
    if (key instanceof BCXDHPrivateKey)        {
            return ((BCXDHPrivateKey)key).engineGetKeyParameters() {
    }
    else if (key instanceof BCEdDSAPrivateKey)        {
            return ((BCEdDSAPrivateKey)key).engineGetKeyParameters();
        }
    else        {
            // see if we can build a key from key.getEncoded()
            try
            {
                byte[] bytes = key.getEncoded();

                if (bytes == null)
                {
                    throw new InvalidKeyException("no encoding for EdEC/XDH private key");
                }

                return PrivateKeyFactory.createKey(bytes);
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("cannot identify EdEC/XDH private key: " + e.getMessage());
            }
        }
    }

}