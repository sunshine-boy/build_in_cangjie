// KyberKeyGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.kyber.KyberKeyGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::kyber

use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::jcajce::spec::KEMExtractSpec
use bouncycastle::jcajce::spec::KEMGenerateSpec
use bouncycastle::pqc::crypto::mlkem::MLKEMExtractor
use bouncycastle::pqc::crypto::mlkem::MLKEMGenerator
use bouncycastle::pqc::crypto::mlkem::MLKEMParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use javax::crypto::KeyGeneratorSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::security

class KyberKeyGeneratorSpi {

    public func engineInit(secureRandom: SecureRandom) {
    throw Error("Operation not supported")
    }

    public func engineGenerateKey(): SecretKey {
    if (genSpec != null)        {
            BCKyberPublicKey pubKey = (BCKyberPublicKey)genSpec.getPublicKey();
            MLKEMGenerator kemGen = new MLKEMGenerator(random);

            SecretWithEncapsulation secEnc = kemGen.generateEncapsulated(pubKey.getKeyParams());

            byte[] sharedSecret = secEnc.getSecret();
            byte[] secret = Arrays.copyOfRange(sharedSecret, 0, (genSpec.getKeySize() + 7) / 8);

            Arrays.clear(sharedSecret);

            SecretKey rv = new SecretKeyWithEncapsulation(new SecretKeySpec(secret, genSpec.getKeyAlgorithmName()), secEnc.getEncapsulation());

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
            BCKyberPrivateKey privKey = (BCKyberPrivateKey)extSpec.getPrivateKey();
            MLKEMExtractor kemExt = new MLKEMExtractor(privKey.getKeyParams());

            byte[] encapsulation = extSpec.getEncapsulation();
            byte[] sharedSecret = kemExt.extractSecret(encapsulation);
            byte[] secret = Arrays.copyOfRange(sharedSecret, 0, (extSpec.getKeySize() + 7) / 8);

            Arrays.clear(sharedSecret);

            SecretKey rv = new SecretKeyWithEncapsulation(new SecretKeySpec(secret, extSpec.getKeyAlgorithmName()), encapsulation);

            Arrays.clear(secret);

            return rv;
        }
    }

}