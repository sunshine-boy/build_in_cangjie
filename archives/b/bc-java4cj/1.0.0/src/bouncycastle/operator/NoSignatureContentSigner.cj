// NoSignatureContentSigner.cj — 自动翻译
// 源: org.bouncycastle.operator.NoSignatureContentSigner
// 模块: bouncycastle::operator

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use std::io

class NoSignatureContentSigner {

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(X509ObjectIdentifiers.id_alg_unsigned)
    }

    public func getOutputStream(): OutputStream {
    return new OutputStream()        {
            @Override
            public void write(byte[] buf, int off, int len)
                throws IOException
            {
                // do nothing
            }

            @Override
            public void write(int i)
                throws IOException
            {
                // do nothing
            }
        }
    }

    public func write(buf: Array<Int8>, off: Int64, len: Int64) {
    // do nothing
    }

    public func getSignature(): Array<Int8> {
    return Array<Int8>(0)
    }

}