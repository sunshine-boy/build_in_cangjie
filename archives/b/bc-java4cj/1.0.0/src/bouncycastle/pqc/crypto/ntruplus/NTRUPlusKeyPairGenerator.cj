// NTRUPlusKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruplus.NTRUPlusKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::ntruplus

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class NTRUPlusKeyPairGenerator {

    public func encryption(): key {
    private NTRUPlusParameters params
    private SecureRandom random
    @Override    public void init(KeyGenerationParameters param)    {
        this.params = ((NTRUPlusKeyGenerationParameters)param).getParameters();
        this.random = param.getRandom();
    }
    @Override    public AsymmetricCipherKeyPair generateKeyPair()    {
        byte[] pk = new byte[params.getPublicKeyBytes()];
        byte[] sk = new byte[params.getSecretKeyBytes()];
        NTRUPlusEngine engine = new NTRUPlusEngine(params);
        byte[] coins = new byte[NTRUPlusEngine.SSBytes]; // NTRUPLUS_SYMBYTES

        int n = params.getN();
        // Create polynomial objects
        short[] f = new short[n];
        short[] finv = new short[n];
        short[] g = new short[n];
        short[] ginv = new short[n];

        // Generate f and finv (retry if f is not invertible)
        boolean fInvertible;
        do
        {
            // Generate random bytes for the seed
            random.nextBytes(coins);
            fInvertible = (engine.genf_derand(f, finv, coins) == 0);
        }
        while (!fInvertible);

        // Generate g and ginv (retry if g is not invertible)
        boolean gInvertible;
        do
        {
            // Generate new random bytes for the seed
            random.nextBytes(coins);
            gInvertible = (engine.geng_derand(g, ginv, coins) == 0);
        }
        while (!gInvertible);

        // Generate the actual key pair using the derived polynomials
        engine.crypto_kem_keypair_derand(pk, sk, f, finv, g, ginv);
        return new AsymmetricCipherKeyPair(new NTRUPlusPublicKeyParameters(params, pk), new NTRUPlusPrivateKeyParameters(params, sk));
    }
    }

    public func init(param: KeyGenerationParameters) {
    this.params = ((NTRUPlusKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let pk: Array<Int8> = Array<Int8>(params.getPublicKeyBytes())
    let sk: Array<Int8> = Array<Int8>(params.getSecretKeyBytes())
    let engine: NTRUPlusEngine = NTRUPlusEngine(params)
    let coins: Array<Int8> = Array<Int8>(NTRUPlusEngine.SSBytes)
    // NTRUPLUS_SYMBYTES
    let n: Int64 = params.getN()
    // Create polynomial objects
    objects        short[] f = new short[n]
    let finv: Array<Int16> = Array<Int16>(n)
    let g: Array<Int16> = Array<Int16>(n)
    let ginv: Array<Int16> = Array<Int16>(n)
    // Generate f and finv (retry if f is not invertible)
    // Generate g and ginv (retry if g is not invertible)
    // Generate the actual key pair using the derived polynomials
    vertible)        boolean fInvertible;        do        {
            // Generate random bytes for the seed
            random.nextBytes(coins);
            fInvertible = (engine.genf_derand(f, finv, coins) == 0);
        }        while (!fInvertible);vertible)        boolean gInvertible;        do        {
            // Generate new random bytes for the seed
            random.nextBytes(coins);
            gInvertible = (engine.geng_derand(g, ginv, coins) == 0);
        }        while (!gInvertible);lynomials        engine.crypto_kem_keypair_derand(pk, sk, f, finv, g, ginv);        return new AsymmetricCipherKeyPair(new NTRUPlusPublicKeyParameters(params, pk), new NTRUPlusPrivateKeyParameters(params, sk))
    }

}