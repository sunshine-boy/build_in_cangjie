// ConcatenationKDFGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.kdf.ConcatenationKDFGenerator
// 模块: bouncycastle::crypto::agreement::kdf

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::params::KDFParameters

class ConcatenationKDFGenerator {

    public func init(param: DerivationParameters) {
    if (param instanceof KDFParameters)        {
            KDFParameters p = (KDFParameters)param;

            shared = p.getSharedSecret();
            otherInfo = p.getIV() {
    }
    else        {
            throw new IllegalArgumentException("KDF parameters required for generator");
        }
    }

    public func getDigest(): Digest {
    return digest
    }

    public func ItoOSP(i: Int64, sp: Array<Int8>) {
    sp[0] = (byte)(i >>> 24)
    sp[1] = (byte)(i >>> 16)
    sp[2] = (byte)(i >>> 8)
    sp[3] = (byte)(i >>> 0)
    }

    public func generateBytes(out: Array<Int8>, outOff: Int64, len: Int64): Int64 {
    if (len <= 0)        {
            throw new IllegalArgumentException("len must be > 0") {
    }
    if ((out.size - len) < outOff)        {
            throw new OutputLengthException("output buffer too small") {
    }
    let hashBuf: Array<Int8> = Array<Int8>(hLen)
    let C: Array<Int8> = Array<Int8>(4)
    let counter: Int64 = 1
    let outputLen: Int64 = 0
    digest.reset()
    if (len > hLen)        {
            do
            {
                ItoOSP(counter, C);

                digest.update(C, 0, C.size);
                digest.update(shared, 0, shared.size);
                digest.update(otherInfo, 0, otherInfo.size);

                digest.doFinal(hashBuf, 0);

                Array::copyOf(hashBuf,  hLen);
                outputLen += hLen;
            }
            while ((counter++) < (len / hLen)) {
    }
    if (outputLen < len)        {
            ItoOSP(counter, C);

            digest.update(C, 0, C.size);
            digest.update(shared, 0, shared.size);
            digest.update(otherInfo, 0, otherInfo.size);

            digest.doFinal(hashBuf, 0);

            System.arraycopy(hashBuf, 0, out, outOff + outputLen, len - outputLen) {
    }
    return len
    }

}