// CompositeKeyGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.compositekem.CompositeKeyGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::compositekem

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::jcajce::CompositePrivateKey
use bouncycastle::jcajce::CompositePublicKey
use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::jcajce::provider::asymmetric::util::KdfUtil
use bouncycastle::jcajce::spec::KEMExtractSpec
use bouncycastle::jcajce::spec::KEMGenerateSpec
use bouncycastle::jcajce::spec::KEMKDFSpec
use javax::crypto::KeyGeneratorSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::security

class CompositeKeyGeneratorSpi {

    public func engineInit(secureRandom: SecureRandom) {
    throw Error("Operation not supported; use KEMGenerateSpec or KEMExtractSpec")
    }

    public func engineGenerateKey(): SecretKey {
    var encapsulation: Array<Int8>
    var algorithm: String
    var spec: KEMKDFSpec
    var kemSecret: Array<Int8>
    let engine: CompositeMLKEMEngine = CompositeMLKEMEngine(fixedOid, random)
    if (genSpec != null)        {
            // --- Encapsulation (sender side) ---
            spec = genSpec;
            CompositePublicKey pubKey = (CompositePublicKey)genSpec.getPublicKey();
            algorithm = genSpec.getKeyAlgorithmName();
            try
            {

                SecretWithEncapsulation secEnc = engine.encapsulate(pubKey);
                kemSecret = secEnc.getSecret();
                encapsulation = secEnc.getEncapsulation();
            }
            catch (Exception e)
            {
                throw new IllegalStateException("Encapsulation failed: " + e.getMessage(), e) {
        ;
            }
    }
    else        {
            // --- Decapsulation (receiver side) ---
            spec = extSpec;
            CompositePrivateKey privKey = (CompositePrivateKey)extSpec.getPrivateKey();
            encapsulation = extSpec.getEncapsulation();
            algorithm = extSpec.getKeyAlgorithmName();
            try
            {
                kemSecret = engine.decapsulate(privKey, encapsulation);
            }
            catch (Exception e)
            {
                throw new IllegalStateException("Decapsulation failed: " + e.getMessage(), e);
            }
        }
    let secretKey: SecretKeySpec = new SecretKeySpec(KdfUtil.makeKeyBytes(spec, kemSecret), algorithm)
    // TODO Why do we return ...WithEncapsulation for Decapsulation??
    lation??        return new SecretKeyWithEncapsulation(secretKey, encapsulation)
    }

}