// BcPGPDataEncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::AEADUtils
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyUtils
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::io::CipherOutputStream
use bouncycastle::crypto::modes::AEADBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PGPAEADDataEncryptor
use bouncycastle::openpgp::operator::PGPDataEncryptor
use bouncycastle::openpgp::operator::PGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::Arrays
use std::io
use std::security

class BcPGPDataEncryptorBuilder {

    public func setWithIntegrityPacket(withIntegrityPacket: Bool): PGPDataEncryptorBuilder {
    this.withIntegrityPacket = withIntegrityPacket
    return this
    }

    public func setUseV5AEAD(): PGPDataEncryptorBuilder {
    this.isV5StyleAEAD = true
    return this
    }

    public func setUseV6AEAD(): PGPDataEncryptorBuilder {
    this.isV5StyleAEAD = false
    return this
    }

    public func setWithAEAD(aeadAlgorithm: Int64, chunkSize: Int64): PGPDataEncryptorBuilder {
    if (encAlgorithm != SymmetricKeyAlgorithmTags.AES_128            && encAlgorithm != SymmetricKeyAlgorithmTags.AES_192            && encAlgorithm != SymmetricKeyAlgorithmTags.AES_256            && encAlgorithm != SymmetricKeyAlgorithmTags.CAMELLIA_128            && encAlgorithm != SymmetricKeyAlgorithmTags.CAMELLIA_192            && encAlgorithm != SymmetricKeyAlgorithmTags.CAMELLIA_256)        {
            throw new IllegalStateException("AEAD algorithms can only be used with AES and Camellia") {
    }
    if (chunkSize < 6)        {
            throw new IllegalArgumentException("minimum chunkSize is 6") {
    }
    this.aeadAlgorithm = aeadAlgorithm
    this.chunkSize = chunkSize - 6
    return this
    }

    public func setSecureRandom(random: SecureRandom): BcPGPDataEncryptorBuilder {
    this.random = random
    return this
    }

    public func getAlgorithm(): Int64 {
    return encAlgorithm
    }

    public func getAeadAlgorithm(): Int64 {
    return aeadAlgorithm
    }

    public func getChunkSize(): Int64 {
    return chunkSize
    }

    public func isV5StyleAEAD(): Bool {
    return isV5StyleAEAD
    }

    public func getSecureRandom(): SecureRandom {
    if (random == null)        {
            random = new SecureRandom() {
    }
    return random
    }

    public func build(keyBytes: Array<Int8>): PGPDataEncryptor {
    if (aeadAlgorithm > 0)        {
            return new MyAeadDataEncryptor(keyBytes) {
    }
    return MyPGPDataEncryptor(keyBytes)
    }

    public func getOutputStream(out: OutputStream): OutputStream {
    return CipherOutputStream(out, c)
    }

    public func getIntegrityCalculator(): PGPDigestCalculator {
    if (withIntegrityPacket)            {
                return new SHA1PGPDigestCalculator() {
    }
    return null
    }

    public func getBlockSize(): Int64 {
    return c.getBlockSize()
    }

    public func getAEADAlgorithm(): Int64 {
    return aeadAlgorithm
    }

    public func getIV(): Array<Int8> {
    return Arrays.clone(iv)
    }

}