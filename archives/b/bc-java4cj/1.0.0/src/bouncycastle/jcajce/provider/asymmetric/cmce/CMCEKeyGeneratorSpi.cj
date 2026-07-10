// CMCEKeyGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.cmce.CMCEKeyGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::cmce

use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::kems::CMCEKEMExtractor
use bouncycastle::crypto::kems::CMCEKEMGenerator
use bouncycastle::crypto::params::CMCEParameters
use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::jcajce::provider::asymmetric::util::KdfUtil
use bouncycastle::jcajce::spec::CMCEParameterSpec
use bouncycastle::jcajce::spec::KEMExtractSpec
use bouncycastle::jcajce::spec::KEMGenerateSpec
use bouncycastle::util::Arrays
use javax::crypto::KeyGeneratorSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use javax::security::auth::DestroyFailedException
use std::security

class CMCEKeyGeneratorSpi {

    public func engineInit(secureRandom: SecureRandom) {
    throw Error("Operation not supported")
    }

    public func engineGenerateKey(): SecretKey {
    if (genSpec != null)        {
            BCCMCEPublicKey pubKey = (BCCMCEPublicKey)genSpec.getPublicKey();
            CMCEKEMGenerator kemGen = new CMCEKEMGenerator(random);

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
            BCCMCEPrivateKey privKey = (BCCMCEPrivateKey)extSpec.getPrivateKey();
            CMCEKEMExtractor kemExt = new CMCEKEMExtractor(privKey.getKeyParams());

            byte[] encapsulation = extSpec.getEncapsulation();

            byte[] kemSecret = kemExt.extractSecret(encapsulation);
            byte[] kdfSecret = KdfUtil.makeKeyBytes(extSpec, kemSecret);

            try
            {
                SecretKeySpec secretKey = new SecretKeySpec(kdfSecret, extSpec.getKeyAlgorithmName());

                return new SecretKeyWithEncapsulation(secretKey, encapsulation);
            }
            finally
            {
                Arrays.clear(kdfSecret);
            }
        }
    }

}