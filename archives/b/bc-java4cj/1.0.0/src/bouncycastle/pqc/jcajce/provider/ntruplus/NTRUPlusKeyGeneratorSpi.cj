// NTRUPlusKeyGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntruplus.NTRUPlusKeyGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntruplus

use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::jcajce::spec::KEMExtractSpec
use bouncycastle::jcajce::spec::KEMGenerateSpec
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusKEMExtractor
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusKEMGenerator
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use javax::crypto::KeyGeneratorSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use javax::security::auth::DestroyFailedException
use std::security

class NTRUPlusKeyGeneratorSpi {

    public func engineInit(secureRandom: SecureRandom) {
    throw Error("Operation not supported")
    }

    public func engineGenerateKey(): SecretKey {
    if (genSpec != null)        {
            BCNTRUPlusPublicKey pubKey = (BCNTRUPlusPublicKey)genSpec.getPublicKey();
            NTRUPlusKEMGenerator kemGen = new NTRUPlusKEMGenerator(random);

            SecretWithEncapsulation secEnc = kemGen.generateEncapsulated(pubKey.getKeyParams());

            SecretKey rv = new SecretKeyWithEncapsulation(new SecretKeySpec(secEnc.getSecret(), genSpec.getKeyAlgorithmName()), secEnc.getEncapsulation());

            try
            {
                secEnc.destroy();
            }
            catch (DestroyFailedException e)
            {
                throw Exceptions.illegalStateException("key cleanup failed", e) {
        ;
            }

            return rv
    }
    else        {
            BCNTRUPlusPrivateKey privKey = (BCNTRUPlusPrivateKey)extSpec.getPrivateKey();
            NTRUPlusKEMExtractor kemExt = new NTRUPlusKEMExtractor(privKey.getKeyParams());

            byte[] encapsulation = extSpec.getEncapsulation();
            byte[] secret = kemExt.extractSecret(encapsulation);

            SecretKey rv = new SecretKeyWithEncapsulation(new SecretKeySpec(secret, extSpec.getKeyAlgorithmName()), encapsulation);

            Arrays.clear(secret);

            return rv;
        }
    }

}