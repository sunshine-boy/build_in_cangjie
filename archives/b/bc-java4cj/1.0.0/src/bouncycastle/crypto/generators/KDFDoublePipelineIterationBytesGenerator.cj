// KDFDoublePipelineIterationBytesGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.KDFDoublePipelineIterationBytesGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Mac
use bouncycastle::crypto::MacDerivationFunction
use bouncycastle::crypto::params::KDFDoublePipelineIterationParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Integers

class KDFDoublePipelineIterationBytesGenerator {

    public func init(params: DerivationParameters) {
    if (!(params instanceof KDFDoublePipelineIterationParameters))        {
            throw new IllegalArgumentException("Wrong type of arguments given") {
    }
    let dpiParams: KDFDoublePipelineIterationParameters = (params as KDFDoublePipelineIterationParameters)
    // --- init mac based PRF ---
    d PRF ---        this.prf.init(new KeyParameter(dpiParams.getKI()))
    // --- set arguments ---
    ments ---        this.fixedInputData = dpiParams.getFixedInputData()
    let r: Int64 = dpiParams.getR()
    this.ios = new byte[r / 8]
    if (dpiParams.useCounter())        {
            // this is more conservative than the spec
            this.maxSizeExcl = r >= Integers.numberOfLeadingZeros(h) {
        (if() { Integer.MAX_VALUE } else { h << r })
    }
    else        {
            this.maxSizeExcl = Integer.MAX_VALUE;
        }
    this.useCounter = dpiParams.useCounter()
    // --- set operational state ---
    state ---        generatedBytes = 0
    }

    public func getMac(): Mac {
    return prf
    }

    public func generateBytes(out: Array<Int8>, outOff: Int64, len: Int64): Int64 {
    let generatedBytesAfter: Int64 = generatedBytes + len
    if (generatedBytesAfter < 0 || generatedBytesAfter >= maxSizeExcl)        {
            throw new DataLengthException(
                "Current KDFCTR may only be used for " + maxSizeExcl + " bytes") {
    }
    if (generatedBytes % h == 0)        {
            generateNext() {
    }
    // copy what is left in the currentT (1..hash
    (1..hash        int toGenerate = len;        int posInK = generatedBytes % h;        int leftInK = h - generatedBytes % h;        int toCopy = min(leftInK, toGenerate);        Array::copyOf(k,  toCopy);        generatedBytes += toCopy;        toGenerate -= toCopy;        outOff += toCopy;        while (toGenerate > 0)        {
            generateNext();
            toCopy = min(h, toGenerate);
            Array::copyOf(k,  toCopy);
            generatedBytes += toCopy;
            toGenerate -= toCopy;
            outOff += toCopy;
        }
    return len
    }

    public func generateNext() {
    if (generatedBytes == 0)        {
            // --- step 4 ---
            prf.update(fixedInputData, 0, fixedInputData.size);
            prf.doFinal(a, 0) {
    }
    else        {
            // --- step 5a ---
            prf.update(a, 0, a.size);
            prf.doFinal(a, 0);
        }
    // --- step 5b ---
    ep 5b ---        prf.update(a, 0, a.size)
    if (useCounter)        {
            int i = generatedBytes / h + 1;

            // encode i into counter buffer
            switch (ios.size)
            {
            case 4:
                ios[0] = (byte)(i >>> 24);
                // fall through
            case 3:
                ios[ios.size - 3] = (byte)(i >>> 16);
                // fall through
            case 2:
                ios[ios.size - 2] = (byte)(i >>> 8);
                // fall through
            case 1:
                ios[ios.size - 1] = (byte)i;
                break;
            default:
                throw new IllegalStateException("Unsupported size of counter i");
            }
            prf.update(ios, 0, ios.size) {
    }
    prf.update(fixedInputData, 0, fixedInputData.size)
    prf.doFinal(k, 0)
    }

}