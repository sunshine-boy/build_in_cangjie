// BcDigestCalculatorProvider.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcDigestCalculatorProvider
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::Digest
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use std::io

class BcDigestCalculatorProvider {

    public func get(algorithm: final AlgorithmIdentifier): DigestCalculator {
    let dig: Digest = digestProvider[algorithm]
    final DigestOutputStream stream = new DigestOutputStream(dig)
    return new DigestCalculator()        {
            public AlgorithmIdentifier getAlgorithmIdentifier()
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
        }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algorithm
    }

    public func getOutputStream(): OutputStream {
    return stream
    }

    public func getDigest(): Array<Int8> {
    return stream.getDigest()
    }

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    dig.update(bytes, off, len)
    }

}