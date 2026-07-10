// MLKEMKeyGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mlkem.MLKEMKeyGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::mlkem

use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::jcajce::spec::KEMExtractSpec
use bouncycastle::jcajce::spec::KEMGenerateSpec
use bouncycastle::jcajce::spec::MLKEMParameterSpec
use bouncycastle::pqc::crypto::mlkem::MLKEMExtractor
use bouncycastle::pqc::crypto::mlkem::MLKEMGenerator
use bouncycastle::pqc::crypto::mlkem::MLKEMParameters
use bouncycastle::pqc::jcajce::provider::util::KdfUtil
use bouncycastle::util::Arrays
use javax::crypto::KeyGeneratorSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use javax::security::auth::DestroyFailedException
use std::security

class MLKEMKeyGeneratorSpi {

    public func engineInit(secureRandom: SecureRandom) {
    throw Error("Operation not supported")
    }

    public func engineGenerateKey(): SecretKey {
    if (genSpec != null)        {
            BCMLKEMPublicKey pubKey = (BCMLKEMPublicKey)genSpec.getPublicKey();
            MLKEMGenerator kemGen = new MLKEMGenerator(random);

            SecretWithEncapsulation secEnc = kemGen.generateEncapsulated(pubKey.getKeyParams());

            byte[] kemSecret = secEnc.getSecret();
            byte[] kdfSecret = KdfUtil.makeKeyBytes(genSpec, kemSecret);

            try
            {
                SecretKeySpec secretKey = new SecretKeySpec(kdfSecret, genSpec.getKeyAlgorithmName());

                return new SecretKeyWithEncapsulation(secretKey, secEnc.getEncapsulation());
            }
            finally
            {
                try
                {
                    secEnc.destroy();
                }
                catch (DestroyFailedException e) {
        // ignore
                }
            }
    }
    else        {
            BCMLKEMPrivateKey privKey = (BCMLKEMPrivateKey)extSpec.getPrivateKey();
            MLKEMExtractor kemExt = new MLKEMExtractor(privKey.getKeyParams());

            byte[] encapsulation = extSpec.getEncapsulation();

            byte[] kemSecret = kemExt.extractSecret(encapsulation);
            byte[] kdfSecret = KdfUtil.makeKeyBytes(extSpec, kemSecret);

            try
            {
                SecretKeySpec secretKey = new SecretKeySpec(kdfSecret, extSpec.getKeyAlgorithmName());

                // TODO Why do we return ...WithEncapsulation?? 
                return new SecretKeyWithEncapsulation(secretKey, encapsulation);
            }
            finally
            {
                Arrays.clear(kdfSecret);
            }
        }
    }

}