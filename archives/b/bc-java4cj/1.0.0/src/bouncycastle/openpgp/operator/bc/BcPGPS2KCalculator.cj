// BcPGPS2KCalculator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPGPS2KCalculator
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::S2K
use bouncycastle::crypto::generators::Argon2BytesGenerator
use bouncycastle::crypto::params::Argon2Parameters
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PGPS2KCalculator

class BcPGPS2KCalculator {

    public func getType(): Int64 {
    return S2K.ARGON_2
    }

    public func makeKey(passPhrase: Array<Rune>, s2k: S2K, keyLen: Int64): Array<Int8> {
    if (s2k.getType() != S2K.ARGON_2)        {
            throw new PGPException("s2k function not Argon2") {
    }
    let keyBytes: Array<Int8> = Array<Int8>(keyLen)
    Argon2Parameters.Builder builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)            .withSalt(s2k.getIV())            .withIterations(s2k.getPasses())            .withParallelism(s2k.getParallelism())            .withMemoryPowOfTwo(s2k.getMemorySizeExponent())            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
    let argon2: Argon2BytesGenerator = Argon2BytesGenerator()
    argon2.init(builder.build())
    argon2.generateBytes(passPhrase, keyBytes)
    return keyBytes
    }

}