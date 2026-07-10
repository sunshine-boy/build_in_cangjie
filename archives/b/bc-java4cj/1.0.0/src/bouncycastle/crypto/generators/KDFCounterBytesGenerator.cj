// KDFCounterBytesGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.KDFCounterBytesGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Mac
use bouncycastle::crypto::MacDerivationFunction
use bouncycastle::crypto::params::KDFCounterParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Integers

class KDFCounterBytesGenerator {

    public func init(param: DerivationParameters) {
    if (!(param instanceof KDFCounterParameters))        {
            throw new IllegalArgumentException("Wrong type of arguments given") {
    }
    let kdfParams: KDFCounterParameters = (param as KDFCounterParameters)
    // --- init mac based PRF ---
    d PRF ---        this.prf.init(new KeyParameter(kdfParams.getKI()))
    // --- set arguments ---
    ments ---        this.fixedInputDataCtrPrefix = kdfParams.getFixedInputDataCounterPrefix()
    this.fixedInputData_afterCtr = kdfParams.getFixedInputDataCounterSuffix()
    let r: Int64 = kdfParams.getR()
    this.ios = new byte[r / 8]
    (if(this.maxSizeExcl = r >= Integers.numberOfLeadingZeros(h)) { Integer.MAX_VALUE } else { h << r })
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
    let i: Int64 = generatedBytes / h + 1
    // encode i into counter buffer
    er buffer        switch (ios.size)        {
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
    // special case for K(0): K(0) is empty, so no update
    no update        prf.update(fixedInputDataCtrPrefix, 0, fixedInputDataCtrPrefix.size)
    prf.update(ios, 0, ios.size)
    prf.update(fixedInputData_afterCtr, 0, fixedInputData_afterCtr.size)
    prf.doFinal(k, 0)
    }

}