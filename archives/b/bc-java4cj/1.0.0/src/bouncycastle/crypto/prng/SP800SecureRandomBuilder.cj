// SP800SecureRandomBuilder.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.SP800SecureRandomBuilder
// 模块: bouncycastle::crypto::prng

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Mac
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::prng::drbg::CTRSP800DRBG
use bouncycastle::crypto::prng::drbg::HMacSP800DRBG
use bouncycastle::crypto::prng::drbg::HashSP800DRBG
use bouncycastle::crypto::prng::drbg::SP80090DRBG
use bouncycastle::util::Arrays
use std::security

class for {

    public func setPersonalizationString(personalizationString: Array<Int8>): SP800SecureRandomBuilder {
    this.personalizationString = Arrays.clone(personalizationString)
    return this
    }

    public func setSecurityStrength(securityStrength: Int64): SP800SecureRandomBuilder {
    this.securityStrength = securityStrength
    return this
    }

    public func setEntropyBitsRequired(entropyBitsRequired: Int64): SP800SecureRandomBuilder {
    this.entropyBitsRequired = entropyBitsRequired
    return this
    }

    public func buildHash(digest: Digest, nonce: Array<Int8>, predictionResistant: Bool): SP800SecureRandom {
    return new SP800SecureRandom(random, entropySourceProvider[entropyBitsRequired], new HashDRBGProvider(digest, nonce, personalizationString, securityStrength), predictionResistant)
    }

    public func buildCTR(cipher: BlockCipher, keySizeInBits: Int64, nonce: Array<Int8>, predictionResistant: Bool): SP800SecureRandom {
    return new SP800SecureRandom(random, entropySourceProvider[entropyBitsRequired], new CTRDRBGProvider(cipher, keySizeInBits, nonce, personalizationString, securityStrength), predictionResistant)
    }

    public func buildHMAC(hMac: Mac, nonce: Array<Int8>, predictionResistant: Bool): SP800SecureRandom {
    return new SP800SecureRandom(random, entropySourceProvider[entropyBitsRequired], new HMacDRBGProvider(hMac, nonce, personalizationString, securityStrength), predictionResistant)
    }

    public func getAlgorithm(): String {
    return "HASH-DRBG-" + getSimplifiedName(digest)
    }

    public func get(entropySource: EntropySource): SP80090DRBG {
    return HashSP800DRBG(digest, securityStrength, entropySource, personalizationString, nonce)
    }

    static public func getSimplifiedName(digest: Digest): String {
    let name: String = digest.getAlgorithmName()
    let dIndex: Int64 = name.indexOf('-')
    if (dIndex > 0 && !name.startsWith("SHA3"))        {
            return name.slice(0, dIndex) + name.substring(dIndex + 1) {
    }
    return name
    }

}