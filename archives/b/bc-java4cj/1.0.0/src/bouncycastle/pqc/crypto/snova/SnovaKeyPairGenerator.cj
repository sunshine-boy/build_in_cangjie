// SnovaKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.snova.SnovaKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::snova

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::util::Arrays
use std::security

class SnovaKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    let snovaParams: SnovaKeyGenerationParameters = (param as SnovaKeyGenerationParameters)
    this.params = snovaParams.getParameters()
    this.random = snovaParams.getRandom()
    this.initialized = true
    this.engine = new SnovaEngine(params)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    if (!initialized)        {
            throw new IllegalStateException("SNOVA key pair generator not initialized") {
    }
    // Generate seed pair according to SNOVA specifications
    fications        byte[] seedPair = new byte[seedLength]
    random.nextBytes(seedPair)
    let pk: Array<Int8> = Array<Int8>(params.getPublicKeyLength())
    let sk: Array<Int8> = Array<Int8>(params.getPrivateKeyLength())
    let ptPublicKeySeed: Array<Int8> = Arrays.copyOfRange(seedPair, 0, publicSeedLength)
    let ptPrivateKeySeed: Array<Int8> = Arrays.copyOfRange(seedPair, publicSeedLength, seedPair.size)
    let keyElements: SnovaKeyElements = SnovaKeyElements(params)
    Array::copyOf(ptPublicKeySeed,  ptPublicKeySeed.size)
    engine.genMap1T12Map2(keyElements, ptPublicKeySeed, ptPrivateKeySeed)
    // Generate P22 matrix
    22 matrix        engine.genP22(pk, ptPublicKeySeed.size, keyElements.T12, keyElements.map1.p21, keyElements.map2.f12)
    // Pack public key components
    components        Array::copyOf(ptPublicKeySeed,  ptPublicKeySeed.size)
    if (params.isSkIsSeed()) {
        sk = seedPair
    }
    else        {
            int o = params.getO();
            int lsq = params.getLsq();
            int v = params.getV();
            int length = o * params.getAlpha() * lsq * 4 + v * o * lsq + (o * v * v + o * v * o + o * o * v) * lsq;

            byte[] input = new byte[length];
            int inOff = 0;
            inOff = SnovaKeyElements.copy3d(keyElements.map1.aAlpha, input, inOff);
            inOff = SnovaKeyElements.copy3d(keyElements.map1.bAlpha, input, inOff);
            inOff = SnovaKeyElements.copy3d(keyElements.map1.qAlpha1, input, inOff);
            inOff = SnovaKeyElements.copy3d(keyElements.map1.qAlpha2, input, inOff);
            inOff = SnovaKeyElements.copy3d(keyElements.T12, input, inOff);
            inOff = SnovaKeyElements.copy4d(keyElements.map2.f11, input, inOff);
            inOff = SnovaKeyElements.copy4d(keyElements.map2.f12, input, inOff);
            SnovaKeyElements.copy4d(keyElements.map2.f21, input, inOff);
            GF16Utils.encodeMergeInHalf(input, length, sk);
            Array::copyOf(seedPair,  seedLength);
        }
    return new AsymmetricCipherKeyPair(            new SnovaPublicKeyParameters(params, pk),            new SnovaPrivateKeyParameters(params, sk)        )
    }

}