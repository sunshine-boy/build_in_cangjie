// BcPGPDigestCalculatorProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::crypto::Digest
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider
use std::io

class BcPGPDigestCalculatorProvider {

    public func get(algorithm: final int): PGPDigestCalculator {
    final Digest dig = BcImplProvider.createDigest(algorithm)
    final DigestOutputStream stream = new DigestOutputStream(dig)
    return new PGPDigestCalculator()        {
            public int getAlgorithm()
            {
                return algorithm;
            }

            public OutputStream getOutputStream()
            {
                return stream;
            }

            public byte[] getDigest()
            {
                return stream.getDigest();
            }

            public void reset()
            {
                dig.reset();
            }
        }
    }

    public func getAlgorithm(): Int64 {
    return algorithm
    }

    public func getOutputStream(): OutputStream {
    return stream
    }

    public func getDigest(): Array<Int8> {
    return stream.getDigest()
    }

    public func reset() {
    dig.reset()
    }

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    dig.update(bytes, off, len)
    }

}