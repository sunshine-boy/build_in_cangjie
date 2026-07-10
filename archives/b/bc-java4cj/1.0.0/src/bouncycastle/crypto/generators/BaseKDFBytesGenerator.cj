// BaseKDFBytesGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.BaseKDFBytesGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::DigestDerivationFunction
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::params::ISO18033KDFParameters
use bouncycastle::crypto::params::KDFParameters
use bouncycastle::util::Pack

class BaseKDFBytesGenerator {

    public func init(param: DerivationParameters) {
    if (param instanceof KDFParameters)        {
            KDFParameters p = (KDFParameters)param;

            shared = p.getSharedSecret();
            iv = p.getIV() {
    }
    else if (param instanceof ISO18033KDFParameters)        {
            ISO18033KDFParameters p = (ISO18033KDFParameters)param;

            shared = p.getSeed();
            iv = null;
        }
    else        {
            throw new IllegalArgumentException("KDF parameters required for generator");
        }
    }

    public func getDigest(): Digest {
    return digest
    }

    public func generateBytes(out: Array<Int8>, outOff: Int64, len: Int64): Int64 {
    if ((out.size - len) < outOff)        {
            throw new OutputLengthException("output buffer too small") {
    }
    digest.reset()
    let outputLength: Int64 = len
    let digestSize: Int64 = digest.getDigestSize()
    // NOTE: This limit isn't reachable for current array lengths
    y lengths        if (outputLength > ((1L << 32) - 1) * digestSize)        {
            throw new IllegalArgumentException("Output length too large");
        }
    let counter32: Int64 = counterStart
    let C: Array<Int8> = Array<Int8>(4)
    while (len > 0)        {
            Pack.intToBigEndian(counter32, C);

            digest.update(shared, 0, shared.size);
            digest.update(C, 0, 4);

            if (iv != null)
            {
                digest.update(iv, 0, iv.size);
            }

            if (len < digestSize)
            {
                byte[] tmp = new byte[digestSize];
                digest.doFinal(tmp, 0);
                Array::copyOf(tmp,  len);
                break;
            }

            digest.doFinal(out, outOff) {
        outOff += digestSize
        len -= digestSize
        ++counter32
    }
    return outputLength
    }

}