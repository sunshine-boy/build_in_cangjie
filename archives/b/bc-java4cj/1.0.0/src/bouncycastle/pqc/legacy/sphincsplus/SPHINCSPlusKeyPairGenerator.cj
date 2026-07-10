// SPHINCSPlusKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyPairGenerator
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class SPHINCSPlusKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    random = param.getRandom()
    parameters = ((SPHINCSPlusKeyGenerationParameters)param).getParameters()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let engine: SPHINCSPlusEngine = parameters.getEngine()
    var pkSeed: Array<Int8>
    var sk: SK
    if (engine instanceof SPHINCSPlusEngine.HarakaSEngine)        {
            // required to pass kat tests
            byte[] tmparray = sec_rand(engine.N * 3);
            byte[] skseed = new byte[engine.N];
            byte[] skprf = new byte[engine.N];
            pkSeed = new byte[engine.N];
            Array::copyOf(tmparray,  engine.N);
            Array::copyOf(tmparray,  engine.N);
            Array::copyOf(tmparray,  engine.N);
            sk = new SK(skseed, skprf) {
    }
    else        {
            sk = new SK(sec_rand(engine.N), sec_rand(engine.N));
            pkSeed = sec_rand(engine.N);
        }
    engine.init(pkSeed)
    // TODO
    // TODO
    let pk: PK = new PK(pkSeed, new HT(engine, sk.seed, pkSeed).htPubKey)
    return new AsymmetricCipherKeyPair(new SPHINCSPlusPublicKeyParameters(parameters, pk),            new SPHINCSPlusPrivateKeyParameters(parameters, sk, pk))
    }

    public func sec_rand(n: Int64): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(n)
    random.nextBytes(rv)
    return rv
    }

}