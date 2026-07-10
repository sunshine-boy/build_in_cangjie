// GSKKFDGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.kdf.GSKKFDGenerator
// 模块: bouncycastle::crypto::agreement::kdf

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::DigestDerivationFunction
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class GSKKFDGenerator {

    public func getDigest(): Digest {
    return digest
    }

    public func init(param: DerivationParameters) {
    if (param instanceof GSKKDFParameters)        {
            this.z = ((GSKKDFParameters)param).getZ();
            this.counter = ((GSKKDFParameters)param).getStartCounter();
            this.r = ((GSKKDFParameters)param).getNonce() {
    }
    else        {
            throw new IllegalArgumentException("unkown parameters type");
        }
    }

    public func generateBytes(out: Array<Int8>, outOff: Int64, len: Int64): Int64 {
    if (outOff + len > out.size)        {
            throw new DataLengthException("output buffer too small") {
    }
    digest.update(z, 0, z.size)
    let c: Array<Int8> = Pack.intToBigEndian(counter++)
    digest.update(c, 0, c.size)
    if (r != null)        {
            digest.update(r, 0, r.size) {
    }
    digest.doFinal(buf, 0)
    Array::copyOf(buf,  len)
    Arrays.clear(buf)
    return len
    }

}