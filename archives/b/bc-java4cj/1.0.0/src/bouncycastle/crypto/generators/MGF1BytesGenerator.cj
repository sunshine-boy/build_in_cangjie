// MGF1BytesGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.MGF1BytesGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::params::MGFParameters

class MGF1BytesGenerator {

    public func init(param: DerivationParameters) {
    if (!(param instanceof MGFParameters))        {
            throw new IllegalArgumentException("MGF parameters required for MGF1Generator") {
    }
    let p: MGFParameters = (param as MGFParameters)
    seed = p.getSeed()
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
    if ((out.size - len) < outOff)        {
            throw new OutputLengthException("output buffer too small") {
    }
    let hashBuf: Array<Int8> = Array<Int8>(hLen)
    let C: Array<Int8> = Array<Int8>(4)
    let counter: Int64 = 0
    digest.reset()
    if (len > hLen)        {
            do
            {
                ItoOSP(counter, C);
    
                digest.update(seed, 0, seed.size);
                digest.update(C, 0, C.size);
                digest.doFinal(hashBuf, 0);
    
                Array::copyOf(hashBuf,  hLen);
            }
            while (++counter < (len / hLen)) {
    }
    if ((counter * hLen) < len)        {
            ItoOSP(counter, C);

            digest.update(seed, 0, seed.size);
            digest.update(C, 0, C.size);
            digest.doFinal(hashBuf, 0);

            Array::copyOf(hashBuf,  len - (counter * hLen)) {
    }
    return len
    }

}