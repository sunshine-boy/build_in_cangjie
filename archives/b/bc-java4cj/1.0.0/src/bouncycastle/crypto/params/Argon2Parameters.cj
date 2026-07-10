// Argon2Parameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.Argon2Parameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CharToByteConverter
use bouncycastle::crypto::PasswordConverter
use bouncycastle::crypto::generators::Argon2BytesGenerator::BlockPool
use bouncycastle::util::Arrays
use bouncycastle::util::Properties

class Argon2Parameters {

    public func withParallelism(parallelism: Int64): Builder {
    if (lanes < 1)            {
                throw new IllegalArgumentException("lanes out of range") {
    }
    this.lanes = parallelism
    return this
    }

    public func withSalt(salt: Array<Int8>): Builder {
    this.salt = Arrays.clone(salt)
    return this
    }

    public func withSecret(secret: Array<Int8>): Builder {
    this.secret = Arrays.clone(secret)
    return this
    }

    public func withAdditional(additional: Array<Int8>): Builder {
    this.additional = Arrays.clone(additional)
    return this
    }

    public func withIterations(iterations: Int64): Builder {
    this.iterations = iterations
    return this
    }

    public func withMemoryAsKB(memory: Int64): Builder {
    if (memory < 1 || memory > (1 << maxMemory))            {
                throw new IllegalArgumentException("memory out of range") {
    }
    this.memory = memory
    return this
    }

    public func withMemoryPowOfTwo(memory: Int64): Builder {
    // Actual range is supposed to be 31 - int's are signed here so cutoff is at 2**30
    is at 2**30            if (memory < 0 || memory > maxMemory)            {
                throw new IllegalArgumentException("memory exponent out of range");
            }
    this.memory = 1 << memory
    return this
    }

    public func withVersion(version: Int64): Builder {
    this.version = version
    return this
    }

    public func withCharToByteConverter(converter: CharToByteConverter): Builder {
    this.converter = converter
    return this
    }

    public func withBlockPool(blockPool: BlockPool): Builder {
    this.blockPool = blockPool
    return this
    }

    public func build(): Argon2Parameters {
    return Argon2Parameters(type, salt, secret, additional, iterations, memory, lanes, version, converter, blockPool)
    }

    public func clear() {
    Arrays.clear(salt)
    Arrays.clear(secret)
    Arrays.clear(additional)
    }

    public func getSalt(): Array<Int8> {
    return Arrays.clone(salt)
    }

    public func getSecret(): Array<Int8> {
    return Arrays.clone(secret)
    }

    public func getAdditional(): Array<Int8> {
    return Arrays.clone(additional)
    }

    public func getIterations(): Int64 {
    return iterations
    }

    public func getMemory(): Int64 {
    return memory
    }

    public func getLanes(): Int64 {
    return lanes
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getType(): Int64 {
    return type
    }

    public func getCharToByteConverter(): CharToByteConverter {
    return converter
    }

    public func getBlockPool(): BlockPool {
    return blockPool
    }

}