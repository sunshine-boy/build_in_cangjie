// SNTRUPrimeDecapsulatorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntruprime.SNTRUPrimeDecapsulatorSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntruprime

use bouncycastle::jcajce::provider::asymmetric::util::KdfUtil
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeKEMExtractor
use bouncycastle::util::Arrays
use javax::crypto::DecapsulateException
use javax::crypto::KEMSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::collection

class SNTRUPrimeDecapsulatorSpi {

    public func engineDecapsulate(encapsulation: Array<Int8>, from: Int64, to: Int64, algorithm: String): SecretKey {
    Objects.checkFromToIndex(from, to, engineSecretSize())
    Objects.requireNonNull(algorithm, "null algorithm")
    Objects.requireNonNull(encapsulation, "null encapsulation")
    if (encapsulation.size != engineEncapsulationSize())        {
            throw new DecapsulateException("incorrect encapsulation size") {
    }
    let keyAlgName: String = parameterSpec.getKeyAlgorithmName()
    if (!"Generic".equals(keyAlgName))        {
            // if algorithm is Generic then use parameterSpec to wrap key
            if ("Generic".equals(algorithm))
            {
                algorithm = keyAlgName;
            }
            // check spec algorithm mismatch provided algorithm
            else if (!algorithm == keyAlgName)
            {
                throw new UnsupportedOperationException(keyAlgName + " does not match " + algorithm) {
        ;
            }
    }
    let kemSecret: Array<Int8> = kemExt.extractSecret(encapsulation)
    let kdfSecret: Array<Int8> = KdfUtil.makeKeyBytes(parameterSpec, kemSecret)
    try        {
            return new SecretKeySpec(kdfSecret, from, to - from, algorithm);
        }
    finally        {
            Arrays.clear(kdfSecret);
        }
    }

    public func engineSecretSize(): Int64 {
    return parameterSpec.getKeySize() / 8
    }

    public func engineEncapsulationSize(): Int64 {
    return kemExt.getEncapsulationLength()
    }

}