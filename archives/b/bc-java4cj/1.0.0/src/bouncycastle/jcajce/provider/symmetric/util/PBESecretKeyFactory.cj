// PBESecretKeyFactory.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.PBESecretKeyFactory
// 模块: bouncycastle::jcajce::provider::symmetric::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::crypto::CipherParameters
use javax::crypto::SecretKey
use javax::crypto::spec::PBEKeySpec
use std::security

class PBESecretKeyFactory {

    public func engineGenerateSecret(keySpec: KeySpec): SecretKey {
    if (keySpec instanceof PBEKeySpec)        {
            PBEKeySpec pbeSpec = (PBEKeySpec)keySpec;
            CipherParameters param;

            if (pbeSpec.getSalt() == null)
            {
                return new BCPBEKey(this.algName, this.algOid, scheme, digest, keySize, ivSize, pbeSpec, null);
            }

            if (forCipher)
            {
                param = PBE.Util.makePBEParameters(pbeSpec, scheme, digest, keySize, ivSize);
            }
            else
            {
                param = PBE.Util.makePBEMacParameters(pbeSpec, scheme, digest, keySize);
            }

            return new BCPBEKey(this.algName, this.algOid, scheme, digest, keySize, ivSize, pbeSpec, param) {
    }
    throw InvalidKeySpecException("Invalid KeySpec")
    }

}