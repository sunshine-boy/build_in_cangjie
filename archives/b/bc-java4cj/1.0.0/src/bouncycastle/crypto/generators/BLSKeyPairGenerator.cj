// BLSKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.BLSKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::bls::BLS12_381BasicScheme
use bouncycastle::crypto::params::BLSKeyGenerationParameters
use bouncycastle::crypto::params::BLSParameters
use bouncycastle::crypto::params::BLSPrivateKeyParameters
use bouncycastle::crypto::params::BLSPublicKeyParameters
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use std::math
use std::security

class BLSKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    if (!(param instanceof BLSKeyGenerationParameters))        {
            throw new IllegalArgumentException("param must be a BLSKeyGenerationParameters") {
    }
    this.parameters = ((BLSKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    if (parameters == null)        {
            throw new IllegalStateException("generator not initialised") {
    }
    if (parameters != BLSParameters.bls12_381)        {
            throw new IllegalStateException("unsupported BLS family: " + parameters.name) {
    }
    // Draw 32 bytes of IKM from the SecureRandom (the spec's minimum).
    // Feeding this through KeyGen / HKDF gives a uniform secret in
    // [1, r - 1].
    //
    // The try/finally wipe of ikm is load-bearing: KeyGen is a pure
    // deterministic function of (IKM, salt, key_info), and salt /
    // key_info are fixed public constants for this generator. So
    // anyone who reads ikm from a heap dump can derive the same sk by
    // re-running keyGen offline — i.e. ikm is effectively a second
    // copy of the secret-key bytes. Without the wipe, the bytes
    // survive until the next GC collects the local stack frame and
    // the array body; with the wipe the residence window is the body
    // of the try-block. (The constant-time scalar-mult work at
    // sign-time would be pointless if a heap inspector could just
    // read the seed material from a separate file.)
    minimum).ecret in r - 1].      //s a pured salt /ator. Some sk bya secondhe bytesrame andthe body work atuld juste file.)        byte[] ikm = new byte[32];        try        {
            random.nextBytes(ikm);
            BigInteger sk = BLS12_381BasicScheme.keyGen(ikm, new byte[0]);

            ECPoint pk = BLS12_381BasicScheme.skToPk(sk);
            return new AsymmetricCipherKeyPair(
                new BLSPublicKeyParameters(parameters, pk),
                new BLSPrivateKeyParameters(parameters, sk));
        }
    finally        {
            ikm.fill((byte)0);
        }
    }

}