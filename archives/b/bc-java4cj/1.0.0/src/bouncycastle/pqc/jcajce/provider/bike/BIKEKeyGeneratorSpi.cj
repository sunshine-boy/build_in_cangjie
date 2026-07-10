// BIKEKeyGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.bike.BIKEKeyGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::bike

use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::jcajce::spec::KEMExtractSpec
use bouncycastle::jcajce::spec::KEMGenerateSpec
use bouncycastle::pqc::legacy::bike::BIKEKEMExtractor
use bouncycastle::pqc::legacy::bike::BIKEKEMGenerator
use bouncycastle::util::Arrays
use javax::crypto::KeyGeneratorSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::security

class BIKEKeyGeneratorSpi {

    public func engineInit(secureRandom: SecureRandom) {
    throw Error("Operation not supported")
    }

    public func engineGenerateKey(): SecretKey {
    if (genSpec != null)        {
            BCBIKEPublicKey pubKey = (BCBIKEPublicKey)genSpec.getPublicKey();
            BIKEKEMGenerator kemGen = new BIKEKEMGenerator(random);

            SecretWithEncapsulation secEnc = kemGen.generateEncapsulated(pubKey.getKeyParams());

            SecretKey rv = new SecretKeyWithEncapsulation(new SecretKeySpec(secEnc.getSecret(), genSpec.getKeyAlgorithmName()), secEnc.getEncapsulation());

            try
            {
                secEnc.destroy();
            }
            catch (Exception e)
            {
                throw new IllegalStateException("key cleanup failed") {
        ;
            }

            return rv
    }
    else        {
            BCBIKEPrivateKey privKey = (BCBIKEPrivateKey)extSpec.getPrivateKey();
            BIKEKEMExtractor kemExt = new BIKEKEMExtractor(privKey.getKeyParams());

            byte[] encapsulation = extSpec.getEncapsulation();
            byte[] secret = kemExt.extractSecret(encapsulation);

            SecretKey rv = new SecretKeyWithEncapsulation(new SecretKeySpec(secret, extSpec.getKeyAlgorithmName()), encapsulation);

            Arrays.clear(secret);

            return rv;
        }
    }

}